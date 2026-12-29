//! Real-time network latency monitoring agent.
//!
//! Captures TCP headers with libpcap, measures RTT and retransmissions for
//! outgoing connections, and streams them to Amazon MSK as JSON.

mod capture;
mod events;
mod msk;
mod tracker;

use std::sync::mpsc;
use std::thread;

use anyhow::{Context, Result, anyhow};
use clap::Parser;
use log::info;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use capture::PacketCapture;
use events::Event;
use msk::MskProducer;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Network interface to capture on
    #[arg(long, default_value = "eth0")]
    interface: String,

    /// Comma-separated MSK IAM bootstrap servers (port 9198 public, 9098 in-VPC)
    #[arg(long)]
    brokers: String,

    /// Kafka topic for RTT events
    #[arg(long, default_value = "net-latency")]
    rtt_topic: String,

    /// Kafka topic for retransmit events
    #[arg(long, default_value = "net-retransmit")]
    retransmit_topic: String,

    /// AWS region
    #[arg(long, default_value = "us-east-1")]
    region: String,
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Args::parse();
    info!(
        "interface={} brokers={} rtt-topic={} retransmit-topic={} region={}",
        args.interface, args.brokers, args.rtt_topic, args.retransmit_topic, args.region
    );

    // Only the AWS SDK's token calls are async; everything else uses threads.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("start tokio runtime")?;

    let mut capture = PacketCapture::open(&args.interface)?;
    let producer = MskProducer::connect(
        &args.brokers,
        args.region,
        args.rtt_topic,
        args.retransmit_topic,
        runtime.handle().clone(),
    )?;

    // First signal: stop capturing, then drain and flush. Second: exit now.
    let stop = capture.stop_handle();
    let mut signals = Signals::new([SIGINT, SIGTERM]).context("install signal handler")?;
    thread::spawn(move || {
        let mut received = signals.forever();
        received.next();
        info!("shutting down");
        stop.breakloop();
        received.next();
        std::process::exit(1);
    });

    // pcap reads block, so capture gets its own thread. It drops the sender
    // when it stops, which ends the loop below.
    let (tx, rx) = mpsc::sync_channel(1000);
    let capture = thread::spawn(move || capture.run(tx));

    for event in rx {
        match &event {
            Event::Rtt(e) => println!(
                "[rtt] {}:{} -> {}:{}  rtt={}us  payload={}B",
                e.src_ip, e.src_port, e.dst_ip, e.dst_port, e.rtt_us, e.payload_bytes
            ),
            Event::Retransmit(e) => println!(
                "[retransmit] {}:{} -> {}:{}  rto={}us  count={}",
                e.src_ip, e.src_port, e.dst_ip, e.dst_port, e.rto_us, e.retransmit_count
            ),
        }
        producer.send(&event);
    }

    producer.close();
    capture.join().map_err(|_| anyhow!("capture thread panicked"))??;
    info!("shutdown complete");
    Ok(())
}
