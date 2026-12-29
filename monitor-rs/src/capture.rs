//! Live packet capture via libpcap, and header parsing.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::SyncSender;

use anyhow::{Context, Result, bail};
use etherparse::{EtherType, LaxNetSlice, LaxSlicedPacket, TransportSlice};
use log::info;
use pcap::{Active, BreakLoop, Capture, Linktype};

use crate::events::Event;
use crate::tracker::{Segment, Tracker};

/// Enough for link (≤16) + IPv4 without options (20) + maximum TCP header (60).
const SNAPLEN: i32 = 96;

// Values returned by pcap_datalink() on Linux and macOS.
const DLT_RAW: Linktype = Linktype(12);
const LINUX_SLL: Linktype = Linktype(113);
const LINUX_SLL_HEADER_LEN: usize = 16;

pub struct PacketCapture {
    handle: Capture<Active>,
    linktype: Linktype,
    local_ip: Ipv4Addr,
}

impl PacketCapture {
    pub fn open(interface: &str) -> Result<Self> {
        // Without the local address, outgoing packets can't be told from incoming ones.
        let local_ip = local_ipv4(interface)?;

        let mut handle = Capture::from_device(interface)
            .context("pcap open")?
            .promisc(true)
            .snaplen(SNAPLEN)
            .timeout(100) // deliver packets promptly when traffic is sparse
            .open()
            .context("pcap open (root or CAP_NET_RAW is required)")?;
        handle.filter("tcp", true).context("bpf filter")?;

        let linktype = handle.get_datalink();
        if !matches!(
            linktype,
            Linktype::ETHERNET | Linktype::NULL | Linktype::LOOP | DLT_RAW | LINUX_SLL
        ) {
            bail!("unsupported link type {} on {interface}", linktype.0);
        }

        info!("interface={interface} local_ip={local_ip}");
        Ok(Self { handle, linktype, local_ip })
    }

    /// Handle that makes `run` return, even while it is blocked waiting for packets.
    pub fn stop_handle(&mut self) -> BreakLoop {
        self.handle.breakloop_handle()
    }

    /// Blocks, sending events until stopped, until the receiver is dropped, or
    /// until the capture fails (for example because the interface went away).
    pub fn run(mut self, events: SyncSender<Event>) -> Result<()> {
        let mut tracker = Tracker::new(self.local_ip);
        loop {
            let packet = match self.handle.next_packet() {
                Ok(packet) => packet,
                Err(pcap::Error::TimeoutExpired) => continue,
                Err(pcap::Error::NoMorePackets) => return Ok(()), // breakloop
                Err(e) => return Err(e).context("pcap read"),
            };

            // timeval field widths differ between Linux and macOS.
            #[allow(clippy::unnecessary_cast)]
            let timestamp_ns = packet.header.ts.tv_sec as i64 * 1_000_000_000
                + packet.header.ts.tv_usec as i64 * 1_000;

            let event = parse_segment(self.linktype, packet.data, timestamp_ns)
                .and_then(|segment| tracker.process(&segment));
            if let Some(event) = event
                && events.send(event).is_err()
            {
                return Ok(());
            }
        }
    }
}

fn local_ipv4(interface: &str) -> Result<Ipv4Addr> {
    let device = pcap::Device::list()
        .context("list interfaces")?
        .into_iter()
        .find(|d| d.name == interface)
        .with_context(|| format!("no such interface: {interface}"))?;
    device
        .addresses
        .iter()
        .find_map(|a| match a.addr {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
        .with_context(|| format!("no IPv4 address on {interface}"))
}

/// Extracts the TCP/IPv4 fields from a captured frame. `None` for anything else.
fn parse_segment(linktype: Linktype, frame: &[u8], timestamp_ns: i64) -> Option<Segment> {
    // The "lax" parser accepts packets whose payload was cut off by the snaplen.
    let packet = match linktype {
        Linktype::ETHERNET => LaxSlicedPacket::from_ethernet(frame).ok()?,
        // BSD loopback: 4-byte address family, then IP.
        Linktype::NULL | Linktype::LOOP => LaxSlicedPacket::from_ip(frame.get(4..)?).ok()?,
        DLT_RAW => LaxSlicedPacket::from_ip(frame).ok()?,
        LINUX_SLL => {
            let ether_type = u16::from_be_bytes([*frame.get(14)?, *frame.get(15)?]);
            LaxSlicedPacket::from_ether_type(
                EtherType(ether_type),
                frame.get(LINUX_SLL_HEADER_LEN..)?,
            )
        }
        _ => return None,
    };

    let Some(LaxNetSlice::Ipv4(ip)) = packet.net else { return None };
    let Some(TransportSlice::Tcp(tcp)) = packet.transport else { return None };
    let ip = ip.header();

    // From header fields, not captured bytes: the snaplen cuts off the payload.
    let headers_len = u32::from(ip.ihl()) * 4 + u32::from(tcp.data_offset()) * 4;
    let payload_len = u32::from(ip.total_len()).saturating_sub(headers_len);

    Some(Segment {
        src: ip.source_addr(),
        src_port: tcp.source_port(),
        dst: ip.destination_addr(),
        dst_port: tcp.destination_port(),
        seq: tcp.sequence_number(),
        ack_num: tcp.acknowledgment_number(),
        syn: tcp.syn(),
        ack: tcp.ack(),
        fin: tcp.fin(),
        rst: tcp.rst(),
        payload_len,
        timestamp_ns,
    })
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;

    use super::*;

    fn frame(payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .tcp(50000, 443, 1234, 1024)
            .ack(5678)
            .options_raw(&[1; 12])
            .unwrap();
        let mut out = Vec::new();
        builder.write(&mut out, payload).unwrap();
        out
    }

    fn check(segment: Segment) {
        assert_eq!(segment.src, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(segment.dst, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!((segment.src_port, segment.dst_port), (50000, 443));
        assert_eq!((segment.seq, segment.ack_num), (1234, 5678));
        assert!(segment.ack && !segment.syn && !segment.fin && !segment.rst);
        assert_eq!(segment.payload_len, 1400);
    }

    #[test]
    fn payload_length_survives_snaplen_truncation() {
        let frame = frame(&[0; 1400]);
        check(parse_segment(Linktype::ETHERNET, &frame[..SNAPLEN as usize], 0).unwrap());
    }

    #[test]
    fn parses_other_link_types() {
        let frame = frame(&[0; 1400]);
        let ip = &frame[14..80];
        check(parse_segment(DLT_RAW, ip, 0).unwrap());

        let null = [&[2, 0, 0, 0], ip].concat();
        check(parse_segment(Linktype::NULL, &null, 0).unwrap());

        let mut sll = vec![0; 14];
        sll.extend([0x08, 0x00]);
        sll.extend(ip);
        check(parse_segment(LINUX_SLL, &sll, 0).unwrap());
    }

    #[test]
    fn ethernet_padding_is_not_payload() {
        let mut frame = frame(&[]);
        frame.extend([0; 6]);
        assert_eq!(parse_segment(Linktype::ETHERNET, &frame, 0).unwrap().payload_len, 0);
    }

    #[test]
    fn rejects_malformed_and_non_tcp() {
        let tcp = frame(&[]);
        for len in 0..tcp.len() {
            assert!(parse_segment(Linktype::ETHERNET, &tcp[..len], 0).is_none(), "len {len}");
        }
        let mut udp = Vec::new();
        PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .udp(1, 2)
            .write(&mut udp, &[0; 40])
            .unwrap();
        assert!(parse_segment(Linktype::ETHERNET, &udp, 0).is_none());
    }
}
