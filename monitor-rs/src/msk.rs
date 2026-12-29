//! Amazon MSK producer: librdkafka with IAM auth (SASL/OAUTHBEARER over TLS).

use std::error::Error;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use aws_config::Region;
use aws_msk_iam_sasl_signer::generate_auth_token;
use log::{error, warn};
use rdkafka::ClientConfig;
use rdkafka::Message;
use rdkafka::client::{ClientContext, OAuthToken};
use rdkafka::error::{KafkaError, RDKafkaErrorCode};
use rdkafka::producer::{BaseRecord, DeliveryResult, Producer, ProducerContext, ThreadedProducer};
use tokio::runtime::Handle;

use crate::events::Event;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(10);
const FLUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// Supplies IAM tokens to librdkafka and logs failed deliveries.
struct MskContext {
    region: Region,
    runtime: Handle,
}

impl ClientContext for MskContext {
    const ENABLE_REFRESH_OAUTH_TOKEN: bool = true;

    /// Called on connect and again before each token expires. Credentials come
    /// from the default AWS chain (env vars, profile, instance or task role).
    fn generate_oauth_token(&self, _: Option<&str>) -> Result<OAuthToken, Box<dyn Error>> {
        let region = self.region.clone();
        let runtime = self.runtime.clone();
        // librdkafka may call this from any thread, and blocking on a future
        // panics on a runtime thread, so always block on a fresh one.
        let result = thread::spawn(move || {
            runtime.block_on(async {
                tokio::time::timeout(TOKEN_TIMEOUT, generate_auth_token(region)).await
            })
        })
        .join()
        .map_err(|_| "token thread panicked")?;

        let (token, lifetime_ms) = result
            .map_err(|_| "timed out".into())
            .and_then(|r| r.map_err(|e| Box::new(e) as Box<dyn Error>))
            .inspect_err(|e| error!("[msk] iam token: {e}"))?;
        Ok(OAuthToken { token, principal_name: String::new(), lifetime_ms })
    }
}

impl ProducerContext for MskContext {
    type DeliveryOpaque = ();

    fn delivery(&self, result: &DeliveryResult<'_>, _: ()) {
        if let Err((e, message)) = result {
            error!("[msk] send error topic={}: {e}", message.topic());
        }
    }
}

pub struct MskProducer {
    producer: ThreadedProducer<MskContext>,
    rtt_topic: String,
    retransmit_topic: String,
}

impl MskProducer {
    /// Connects using IAM auth. `brokers` are the IAM bootstrap endpoints:
    /// port 9198 for public access, 9098 from inside the VPC.
    pub fn connect(
        brokers: &str,
        region: String,
        rtt_topic: String,
        retransmit_topic: String,
        runtime: Handle,
    ) -> Result<Self> {
        let mut config = ClientConfig::new();
        config
            .set("bootstrap.servers", brokers)
            .set("security.protocol", "SASL_SSL")
            .set("sasl.mechanisms", "OAUTHBEARER")
            // OpenSSL is linked statically, so look up the system CA bundle.
            .set("ssl.ca.location", "probe");
        Self::from_config(config, region, rtt_topic, retransmit_topic, runtime)
    }

    fn from_config(
        mut config: ClientConfig,
        region: String,
        rtt_topic: String,
        retransmit_topic: String,
        runtime: Handle,
    ) -> Result<Self> {
        let context = MskContext { region: Region::new(region), runtime };
        let producer: ThreadedProducer<_> = config
            .set("client.id", "rtm-monitor")
            .set("acks", "1")
            .set("message.timeout.ms", "30000")
            // Same key → partition mapping as the previous Go (sarama) agent.
            .set("partitioner", "fnv1a_random")
            .create_with_context(context)
            .context("create producer")?;

        // librdkafka connects lazily; fail at startup if MSK is unreachable.
        producer.client().fetch_metadata(None, CONNECT_TIMEOUT).context("connect to MSK")?;

        Ok(Self { producer, rtt_topic, retransmit_topic })
    }

    /// Queues an event for delivery. Blocks only while the local queue is full.
    pub fn send(&self, event: &Event) {
        let topic = match event {
            Event::Rtt(_) => &self.rtt_topic,
            Event::Retransmit(_) => &self.retransmit_topic,
        };
        let key = event.partition_key();
        let payload = serde_json::to_vec(event).expect("events always serialize");

        let mut record = BaseRecord::to(topic).key(&key).payload(&payload);
        while let Err((e, rejected)) = self.producer.send(record) {
            if e != KafkaError::MessageProduction(RDKafkaErrorCode::QueueFull) {
                error!("[msk] send error topic={topic}: {e}");
                return;
            }
            // Drains within message.timeout.ms even if MSK is down.
            thread::sleep(Duration::from_millis(50));
            record = rejected;
        }
    }

    /// Waits for queued events to be delivered.
    pub fn close(self) {
        if let Err(e) = self.producer.flush(FLUSH_TIMEOUT) {
            warn!("[msk] {} events undelivered at shutdown: {e}", self.producer.in_flight_count());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use rdkafka::consumer::{BaseConsumer, Consumer};
    use rdkafka::mocking::MockCluster;

    use super::*;
    use crate::events::{NetworkEvent, RetransmitEvent};

    #[test]
    fn events_reach_their_topics() {
        let cluster = MockCluster::new(1).unwrap();
        cluster.create_topic("rtt", 1, 1).unwrap();
        cluster.create_topic("retransmit", 1, 1).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();

        let mut config = ClientConfig::new();
        config.set("bootstrap.servers", cluster.bootstrap_servers());
        let producer = MskProducer::from_config(
            config.clone(),
            "us-east-1".into(),
            "rtt".into(),
            "retransmit".into(),
            runtime.handle().clone(),
        )
        .unwrap();

        let (src_ip, dst_ip) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let rtt = Event::Rtt(NetworkEvent {
            src_ip,
            src_port: 1,
            dst_ip,
            dst_port: 443,
            payload_bytes: 10,
            rtt_us: 20,
            timestamp_ns: 30,
        });
        let retransmit = Event::Retransmit(RetransmitEvent {
            src_ip,
            src_port: 1,
            dst_ip,
            dst_port: 443,
            rto_us: 20,
            retransmit_count: 1,
            timestamp_ns: 30,
        });
        producer.send(&rtt);
        producer.send(&retransmit);
        producer.close();

        for (topic, event) in [("rtt", rtt), ("retransmit", retransmit)] {
            let consumer: BaseConsumer = config
                .clone()
                .set("group.id", topic)
                .set("auto.offset.reset", "earliest")
                .create()
                .unwrap();
            consumer.subscribe(&[topic]).unwrap();
            // poll() may return None early on consumer group events.
            let deadline = Instant::now() + Duration::from_secs(20);
            let message = loop {
                if let Some(message) = consumer.poll(Duration::from_millis(100)) {
                    break message.unwrap();
                }
                assert!(Instant::now() < deadline, "no message on {topic}");
            };
            assert_eq!(message.key(), Some(event.partition_key().as_bytes()));
            assert_eq!(message.payload(), Some(&serde_json::to_vec(&event).unwrap()[..]));
        }
    }
}
