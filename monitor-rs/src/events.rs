//! Event types and their JSON wire format.

use std::net::Ipv4Addr;

use serde::Serialize;

/// One measured TCP round trip. `src` is always the local machine, `dst` the remote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkEvent {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    /// Payload of the data segment that was ACKed; 0 for a handshake RTT.
    pub payload_bytes: u32,
    pub rtt_us: u32,
    pub timestamp_ns: i64,
}

/// One retransmission of a SYN or data segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetransmitEvent {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    /// Time since the original transmission.
    pub rto_us: u32,
    /// How many times this segment has been retransmitted so far.
    pub retransmit_count: u32,
    pub timestamp_ns: i64,
}

/// Serializes as the inner event, with no enum tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Event {
    Rtt(NetworkEvent),
    Retransmit(RetransmitEvent),
}

impl Event {
    /// Kafka partition key: `<src_ip>:<src_port>-><dst_ip>`.
    pub fn partition_key(&self) -> String {
        let (src_ip, src_port, dst_ip) = match self {
            Event::Rtt(e) => (e.src_ip, e.src_port, e.dst_ip),
            Event::Retransmit(e) => (e.src_ip, e.src_port, e.dst_ip),
        };
        format!("{src_ip}:{src_port}->{dst_ip}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 166);
    const DST: Ipv4Addr = Ipv4Addr::new(140, 82, 112, 26);

    #[test]
    fn rtt_wire_format() {
        let event = Event::Rtt(NetworkEvent {
            src_ip: SRC,
            src_port: 55495,
            dst_ip: DST,
            dst_port: 443,
            payload_bytes: 1448,
            rtt_us: 31279,
            timestamp_ns: 1772952115698113000,
        });
        assert_eq!(
            serde_json::to_string(&event).unwrap(),
            r#"{"src_ip":"192.168.0.166","src_port":55495,"dst_ip":"140.82.112.26","dst_port":443,"payload_bytes":1448,"rtt_us":31279,"timestamp_ns":1772952115698113000}"#
        );
        assert_eq!(event.partition_key(), "192.168.0.166:55495->140.82.112.26");
    }

    #[test]
    fn retransmit_wire_format() {
        let event = Event::Retransmit(RetransmitEvent {
            src_ip: SRC,
            src_port: 55495,
            dst_ip: DST,
            dst_port: 443,
            rto_us: 201000,
            retransmit_count: 1,
            timestamp_ns: 1772952115698113000,
        });
        assert_eq!(
            serde_json::to_string(&event).unwrap(),
            r#"{"src_ip":"192.168.0.166","src_port":55495,"dst_ip":"140.82.112.26","dst_port":443,"rto_us":201000,"retransmit_count":1,"timestamp_ns":1772952115698113000}"#
        );
        assert_eq!(event.partition_key(), "192.168.0.166:55495->140.82.112.26");
    }
}
