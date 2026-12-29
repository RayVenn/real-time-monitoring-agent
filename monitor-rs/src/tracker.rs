//! RTT and retransmission state machine. Pure logic: segments in, events out.
//!
//! RTT strategy (local machine as client):
//!   - Outgoing SYN     → record timestamp in `pending_syns`
//!   - Incoming SYN-ACK → emit RTT (payload = 0), delete entry
//!   - Outgoing DATA    → record timestamp in `pending_seqs`, keyed by next_seq
//!   - Incoming ACK     → emit RTT (payload), delete entry
//!
//! A segment whose key is still pending when it is seen again is a retransmission.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::events::{Event, NetworkEvent, RetransmitEvent};

/// Entries not (re)transmitted for this long are dropped. A cumulative ACK
/// matches only the last segment it covers, so the earlier ones would otherwise
/// stay in the map forever. Longer than TCP's usual 120 s maximum RTO, so an
/// active retransmission sequence is never cut short.
const PENDING_TTL_US: u64 = 180 * 1_000_000;
const PRUNE_INTERVAL_US: u64 = 30 * 1_000_000;

/// The header fields of one captured TCP/IPv4 packet that the tracker needs.
#[derive(Debug, Clone, Copy)]
pub struct Segment {
    pub src: Ipv4Addr,
    pub src_port: u16,
    pub dst: Ipv4Addr,
    pub dst_port: u16,
    pub seq: u32,
    pub ack_num: u32,
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub payload_len: u32,
    pub timestamp_ns: i64,
}

/// A connection, always seen from the local side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnKey {
    local: Ipv4Addr,
    local_port: u16,
    remote: Ipv4Addr,
    remote_port: u16,
}

/// A connection plus the sequence number the remote will ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SeqKey {
    conn: ConnKey,
    next_seq: u32,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    first_sent_us: u64,
    last_sent_us: u64,
    payload: u32,
    retransmits: u32,
}

impl Pending {
    fn new(now_us: u64, payload: u32) -> Self {
        Self { first_sent_us: now_us, last_sent_us: now_us, payload, retransmits: 0 }
    }
}

pub struct Tracker {
    local_ip: Ipv4Addr,
    pending_syns: HashMap<ConnKey, Pending>,
    pending_seqs: HashMap<SeqKey, Pending>,
    last_prune_us: u64,
}

impl Tracker {
    pub fn new(local_ip: Ipv4Addr) -> Self {
        Self {
            local_ip,
            pending_syns: HashMap::new(),
            pending_seqs: HashMap::new(),
            last_prune_us: 0,
        }
    }

    pub fn process(&mut self, seg: &Segment) -> Option<Event> {
        let now_us = (seg.timestamp_ns / 1_000) as u64;
        self.prune(now_us);

        if seg.fin || seg.rst {
            return None;
        }

        if seg.src == self.local_ip {
            let conn = ConnKey {
                local: seg.src,
                local_port: seg.src_port,
                remote: seg.dst,
                remote_port: seg.dst_port,
            };
            if seg.syn && !seg.ack {
                on_sent(&mut self.pending_syns, conn, conn, 0, now_us, seg.timestamp_ns)
            } else if !seg.syn && seg.payload_len > 0 {
                // Sequence numbers wrap at u32::MAX, matching TCP semantics.
                let key = SeqKey { conn, next_seq: seg.seq.wrapping_add(seg.payload_len) };
                on_sent(
                    &mut self.pending_seqs,
                    key,
                    conn,
                    seg.payload_len,
                    now_us,
                    seg.timestamp_ns,
                )
            } else {
                None
            }
        } else if seg.ack {
            // Remote → local, so the pending key is the reverse of this packet.
            let conn = ConnKey {
                local: seg.dst,
                local_port: seg.dst_port,
                remote: seg.src,
                remote_port: seg.src_port,
            };
            let sent = if seg.syn {
                self.pending_syns.remove(&conn)
            } else {
                self.pending_seqs.remove(&SeqKey { conn, next_seq: seg.ack_num })
            }?;
            let rtt_us = elapsed_us(now_us, sent.first_sent_us);
            (rtt_us > 0).then_some(Event::Rtt(NetworkEvent {
                src_ip: conn.local,
                src_port: conn.local_port,
                dst_ip: conn.remote,
                dst_port: conn.remote_port,
                payload_bytes: sent.payload,
                rtt_us,
                timestamp_ns: seg.timestamp_ns,
            }))
        } else {
            None
        }
    }

    fn prune(&mut self, now_us: u64) {
        if now_us.saturating_sub(self.last_prune_us) < PRUNE_INTERVAL_US {
            return;
        }
        self.last_prune_us = now_us;
        let live = |p: &Pending| now_us.saturating_sub(p.last_sent_us) < PENDING_TTL_US;
        self.pending_syns.retain(|_, p| live(p));
        self.pending_seqs.retain(|_, p| live(p));
    }
}

/// Records an outgoing segment, or reports a retransmission if it is already pending.
fn on_sent<K: Eq + std::hash::Hash>(
    pending: &mut HashMap<K, Pending>,
    key: K,
    conn: ConnKey,
    payload: u32,
    now_us: u64,
    timestamp_ns: i64,
) -> Option<Event> {
    let Some(sent) = pending.get_mut(&key) else {
        pending.insert(key, Pending::new(now_us, payload));
        return None;
    };
    sent.retransmits += 1;
    sent.last_sent_us = now_us;
    Some(Event::Retransmit(RetransmitEvent {
        src_ip: conn.local,
        src_port: conn.local_port,
        dst_ip: conn.remote,
        dst_port: conn.remote_port,
        rto_us: elapsed_us(now_us, sent.first_sent_us),
        retransmit_count: sent.retransmits,
        timestamp_ns,
    }))
}

/// Saturates at 0 if pcap timestamps arrive out of order.
fn elapsed_us(now_us: u64, then_us: u64) -> u32 {
    u32::try_from(now_us.saturating_sub(then_us)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

    fn outgoing(at_us: i64) -> Segment {
        Segment {
            src: LOCAL,
            src_port: 50000,
            dst: REMOTE,
            dst_port: 443,
            seq: 0,
            ack_num: 0,
            syn: false,
            ack: true,
            fin: false,
            rst: false,
            payload_len: 0,
            timestamp_ns: at_us * 1_000,
        }
    }

    fn incoming(at_us: i64) -> Segment {
        Segment { src: REMOTE, src_port: 443, dst: LOCAL, dst_port: 50000, ..outgoing(at_us) }
    }

    fn syn(at_us: i64) -> Segment {
        Segment { syn: true, ack: false, ..outgoing(at_us) }
    }

    fn syn_ack(at_us: i64) -> Segment {
        Segment { syn: true, ..incoming(at_us) }
    }

    fn data(at_us: i64, seq: u32, len: u32) -> Segment {
        Segment { seq, payload_len: len, ..outgoing(at_us) }
    }

    fn ack(at_us: i64, ack_num: u32) -> Segment {
        Segment { ack_num, ..incoming(at_us) }
    }

    fn rtt(payload_bytes: u32, rtt_us: u32, at_us: i64) -> Option<Event> {
        Some(Event::Rtt(NetworkEvent {
            src_ip: LOCAL,
            src_port: 50000,
            dst_ip: REMOTE,
            dst_port: 443,
            payload_bytes,
            rtt_us,
            timestamp_ns: at_us * 1_000,
        }))
    }

    fn retransmit(rto_us: u32, retransmit_count: u32, at_us: i64) -> Option<Event> {
        Some(Event::Retransmit(RetransmitEvent {
            src_ip: LOCAL,
            src_port: 50000,
            dst_ip: REMOTE,
            dst_port: 443,
            rto_us,
            retransmit_count,
            timestamp_ns: at_us * 1_000,
        }))
    }

    #[test]
    fn handshake_rtt() {
        let mut t = Tracker::new(LOCAL);
        assert_eq!(t.process(&syn(1_000)), None);
        assert_eq!(t.process(&syn_ack(1_250)), rtt(0, 250, 1_250));
        assert_eq!(t.process(&syn_ack(1_300)), None, "entry is consumed");
    }

    #[test]
    fn data_rtt() {
        let mut t = Tracker::new(LOCAL);
        assert_eq!(t.process(&data(1_000, 100, 50)), None);
        assert_eq!(t.process(&ack(1_100, 149)), None, "ACK for another sequence");
        assert_eq!(t.process(&ack(1_400, 150)), rtt(50, 400, 1_400));
        assert_eq!(t.process(&ack(1_500, 150)), None, "duplicate ACK");
    }

    #[test]
    fn sequence_number_wraps() {
        let mut t = Tracker::new(LOCAL);
        t.process(&data(1_000, u32::MAX - 9, 30));
        assert_eq!(t.process(&ack(1_100, 20)), rtt(30, 100, 1_100));
    }

    #[test]
    fn retransmits_accumulate_and_reset_after_ack() {
        let mut t = Tracker::new(LOCAL);
        t.process(&data(1_000, 100, 50));
        assert_eq!(t.process(&data(201_000, 100, 50)), retransmit(200_000, 1, 201_000));
        assert_eq!(t.process(&data(601_000, 100, 50)), retransmit(600_000, 2, 601_000));
        assert_eq!(t.process(&ack(602_000, 150)), rtt(50, 601_000, 602_000));
        t.process(&data(700_000, 100, 50));
        assert_eq!(t.process(&data(700_500, 100, 50)), retransmit(500, 1, 700_500));
    }

    #[test]
    fn syn_retransmit() {
        let mut t = Tracker::new(LOCAL);
        t.process(&syn(1_000));
        assert_eq!(t.process(&syn(1_001_000)), retransmit(1_000_000, 1, 1_001_000));
    }

    #[test]
    fn zero_or_negative_rtt_is_dropped() {
        let mut t = Tracker::new(LOCAL);
        t.process(&data(1_000, 100, 50));
        assert_eq!(t.process(&ack(1_000, 150)), None);
        t.process(&data(2_000, 200, 50));
        assert_eq!(t.process(&ack(1_900, 250)), None);
    }

    #[test]
    fn ignores_server_side_and_teardown_segments() {
        let mut t = Tracker::new(LOCAL);
        // Remote is the client.
        t.process(&Segment { syn: true, ack: false, ..incoming(1_000) });
        assert_eq!(t.process(&Segment { syn: true, ..outgoing(1_100) }), None);
        // FIN and RST are never timed, even when they carry data or an ACK.
        t.process(&Segment { fin: true, ..data(2_000, 100, 50) });
        assert_eq!(t.process(&ack(2_100, 150)), None);
        t.process(&data(3_000, 200, 50));
        assert_eq!(t.process(&Segment { rst: true, ..ack(3_100, 250) }), None);
    }

    #[test]
    fn stale_entries_are_pruned_but_active_retransmits_survive() {
        let mut t = Tracker::new(LOCAL);
        const SEC: i64 = 1_000_000;
        t.process(&data(SEC, 100, 50)); // never individually ACKed
        t.process(&data(SEC, 150, 50));
        t.process(&data(121 * SEC, 150, 50));
        assert_eq!(t.process(&data(241 * SEC, 150, 50)), retransmit(240_000_000, 2, 241 * SEC));
        assert_eq!(t.pending_seqs.len(), 1);
    }
}
