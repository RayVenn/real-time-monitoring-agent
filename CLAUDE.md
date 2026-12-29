# Real-Time Network Latency Monitoring Agent

## Project Overview

A real-time network latency monitoring agent built with **Rust** and **libpcap**. It captures live TCP packets on a network interface, measures round-trip time (RTT) for outgoing connections, and streams structured events to **Amazon MSK (Managed Kafka)**.

**Primary goals:** Build production-quality observability tooling; strong AWS interview material.

---

## Architecture

```
┌──────────────────────────────────────────┐
│          Network Interface (en0)         │
│  Live TCP packet capture via libpcap     │
└─────────────────────┬────────────────────┘
                      │  raw packets
┌─────────────────────▼────────────────────┐
│        Rust Agent (monitor-rs)           │
│  - Parses Ethernet → IPv4 → TCP          │
│  - Tracks outgoing SYN + DATA packets    │
│  - Computes RTT when remote sends ACK    │
│  - Sends events via mpsc channel         │
└─────────────────────┬────────────────────┘
                      │  channel
┌─────────────────────▼────────────────────┐
│        MSK Producer (rdkafka)            │
│  - Serializes events to JSON             │
│  - Produces to two Kafka topics          │
│  - IAM auth via SASL/OAUTHBEARER + TLS   │
└──────────┬──────────────────┬────────────┘
           │                  │
  ┌────────▼──────┐  ┌────────▼──────────┐
  │ net-latency   │  │  net-retransmit   │
  │ (RTT events)  │  │ (retransmit events│
  └───────────────┘  └───────────────────┘
           │                  │
  ┌────────▼──────────────────▼────────────┐
  │     Amazon MSK (Managed Kafka)         │
  │     → AWS Flink / CloudWatch           │
  └────────────────────────────────────────┘
```

---

## Workspace Structure

```
real-time-monitoring-agent/
├── CLAUDE.md                    # This file
│
├── monitor-rs/                  # Rust agent binary
│   ├── Cargo.toml
│   ├── Cargo.lock
│   └── src/
│       ├── main.rs              # CLI args, signal handling, main drain loop
│       ├── capture.rs           # pcap capture loop + header parsing
│       ├── tracker.rs           # RTT / retransmit state machine (no I/O)
│       ├── msk.rs               # MSK producer (rdkafka + IAM token signer)
│       └── events.rs            # NetworkEvent, RetransmitEvent types
│
└── infra/                       # CDK TypeScript — MSK stack only
    ├── cdk.json
    ├── package.json
    ├── tsconfig.json
    ├── bin/infra.ts             # App entry point → RtmMskStack
    └── lib/msk-stack.ts        # MSK cluster + security groups + SSM exports
```

---

## Tech Stack

| Component      | Crate                       | Purpose                              |
|----------------|-----------------------------|--------------------------------------|
| Packet capture | `pcap`                      | Live capture via libpcap             |
| Packet parsing | `etherparse`                | Ethernet/IPv4/TCP decoding           |
| Kafka client   | `rdkafka`                   | Produce to MSK topics (librdkafka)   |
| MSK IAM auth   | `aws-msk-iam-sasl-signer`   | SASL/OAUTHBEARER token for MSK IAM   |
| AWS auth       | `aws-config`                | Default credential chain (IAM roles) |
| Async runtime  | `tokio`                     | Runs the async AWS token calls only  |
| Serialization  | `serde` / `serde_json`      | Serialize events to JSON             |
| CLI            | `clap`                      | Argument parsing                     |
| Logging        | `log` / `env_logger`        | Logs to stderr, filter via `RUST_LOG`|

**Auth:** MSK IAM auth via SASL/OAUTHBEARER over TLS. `aws-msk-iam-sasl-signer` generates a short-lived token from the default credential chain (env vars → `~/.aws/credentials` → EC2 instance profile → ECS task role). No passwords, no hardcoded SASL config. Attach an IAM role with `kafka-cluster:*` on the target cluster and topics.

MSK IAM bootstrap endpoints (TLS) use port **9198** for public access and **9098** from inside the VPC.

---

## How RTT Is Measured

We only measure RTT for **outgoing** connections (local machine as client):

1. **Local sends SYN** → timestamp recorded in `pending_syns`
2. **Remote sends SYN-ACK** → handshake RTT = now − SYN timestamp
3. **Local sends DATA** → `next_seq = seq + payload_len` recorded in `pending_seqs`
4. **Remote sends ACK** → data RTT = now − DATA timestamp

All emitted events have `src = local machine`, `dst = remote`. RTT is always > 0 (zero-RTT events are dropped).

Retransmissions are detected when the same key arrives before its ACK. Each retransmit emits a `RetransmitEvent` with cumulative count and time-since-original.

---

## Event Schemas

### NetworkEvent → topic `net-latency`

**Partition key:** `<src_ip>:<src_port>-><dst_ip>`

```json
{
  "src_ip":        "192.168.0.166",
  "src_port":      55495,
  "dst_ip":        "140.82.112.26",
  "dst_port":      443,
  "payload_bytes": 1448,
  "rtt_us":        31279,
  "timestamp_ns":  1772952115698113000
}
```

### RetransmitEvent → topic `net-retransmit`

**Partition key:** `<src_ip>:<src_port>-><dst_ip>`

```json
{
  "src_ip":           "192.168.0.166",
  "src_port":         55495,
  "dst_ip":           "140.82.112.26",
  "dst_port":         443,
  "rto_us":           201000,
  "retransmit_count": 1,
  "timestamp_ns":     1772952115698113000
}
```

---

## Building & Running

### Prerequisites

```bash
brew install libpcap cmake   # macOS
# or: apt install build-essential cmake perl libpcap-dev  (Linux)
```

A Rust toolchain (1.94.1+) is required. librdkafka and OpenSSL are compiled from
source and linked statically, so the first build takes a few minutes.

AWS credentials must be configured (env vars, `~/.aws/credentials`, or instance role).

### Deploy MSK infra

```bash
cd infra
npm install
npx cdk deploy          # deploys RtmMskStack
# After deploy, note the BrokersIamPublic output (port 9198)
```

### Build agent

```bash
cd monitor-rs
cargo build --release
cargo test
```

### Run agent

```bash
# Requires root for raw packet capture.
# Use the BrokersIamPublic output from cdk deploy (port 9198).
sudo ./target/release/monitor \
  --interface en0 \
  --brokers <BrokersIamPublic output> \
  --rtt-topic net-latency \
  --retransmit-topic net-retransmit \
  --region us-east-1
```

### CLI Options

| Flag                  | Default           | Description                                      |
|-----------------------|-------------------|--------------------------------------------------|
| `--interface`         | `eth0`            | Network interface to capture on                  |
| `--brokers`           | *(required)*      | Comma-separated MSK bootstrap servers (port 9198)|
| `--rtt-topic`         | `net-latency`     | Kafka topic for RTT events                       |
| `--retransmit-topic`  | `net-retransmit`  | Kafka topic for retransmit events                |
| `--region`            | `us-east-1`       | AWS region                                       |

---

## Key Implementation Notes

- **`snaplen=96`** — captures headers only. Payload *length* is computed from IP total length − IP header − TCP header, all of which are in the first 96 bytes. `etherparse`'s "lax" parser is used because the captured payload is truncated.
- **Threads + channel** — capture runs in a dedicated thread (pcap is blocking); the main thread drains a bounded `mpsc` channel and produces to Kafka.
- **`Tracker` is pure** — segments in, events out, no I/O. RTT and retransmit logic is unit-tested without a network interface.
- **`next_seq` wrapping** — `seq.wrapping_add(payload_len)` matches TCP sequence number semantics.
- **Out-of-order timestamps** — elapsed time saturates at 0, and zero RTTs are dropped.
- **Pending entry expiry** — a cumulative ACK only matches the last segment it covers, so entries not (re)sent for 180 s are pruned to keep memory bounded.
- **Shutdown** — SIGINT/SIGTERM calls `pcap_breakloop`, which wakes the capture thread even on an idle interface; queued events are then flushed (up to 10 s). A second signal exits immediately.
- **Delivery** — sends are asynchronous with `acks=1`; failures are logged from the delivery callback. The `fnv1a_random` partitioner keeps the key → partition mapping of the earlier Go (sarama) agent.
- **MSK IAM auth** — `MskContext` implements rdkafka's `ClientContext::generate_oauth_token`; librdkafka calls it on connect and before each token expires.
