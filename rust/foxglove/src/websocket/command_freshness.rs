use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Buf;
use serde::Deserialize;

use super::ws_protocol::client::MessageData;
use super::{Client, ClientChannel, ClientChannelId};
use crate::FoxgloveError;

const MAX_COMMAND_CHANNELS: usize = 64;
const MAX_COMMAND_FRAME_SIZE: usize = 512;
const COMMAND_HEADER: [u8; 2] = [0x43, 5];

/// An optional monotonic command deadline on the receiving host.
pub struct CommandDeadline(Option<Instant>);

impl CommandDeadline {
    /// Tests whether the command has no deadline or is still within its deadline.
    pub fn is_fresh(&self) -> bool {
        self.0.is_none_or(|deadline| Instant::now() < deadline)
    }
}

type RegistrationCheck = dyn Fn(Client, &ClientChannel) -> bool + Send + Sync;

type CommandHandler = dyn Fn(Client, &ClientChannel, &[u8], &CommandDeadline) + Send + Sync;

/// Configures deadline-checked client publications for explicitly permitted topics.
pub struct CommandFreshnessPolicy {
    topics: HashMap<String, Option<u32>>,
    handler: Box<CommandHandler>,
    registration_check: Option<Box<RegistrationCheck>>,
}

impl CommandFreshnessPolicy {
    /// Creates a policy from exact topic names and a synchronous publication handler.
    ///
    /// Topics have no deadline until configured with [`Self::with_topic_deadlines`].
    /// The handler must check the deadline just before applying the command. Ordinary
    /// publication callbacks are not used for these commands.
    pub fn new(
        topics: impl IntoIterator<Item = String>,
        handler: impl Fn(Client, &ClientChannel, &[u8], &CommandDeadline) + Send + Sync + 'static,
    ) -> Self {
        Self {
            topics: topics.into_iter().map(|topic| (topic, None)).collect(),
            handler: Box::new(handler),
            registration_check: None,
        }
    }

    /// Requires a maximum age, in milliseconds, for selected policy topics.
    ///
    /// Returns an error for an unknown topic, duplicate entry, or zero deadline.
    pub fn with_topic_deadlines(
        mut self,
        deadlines: impl IntoIterator<Item = (String, u32)>,
    ) -> Result<Self, FoxgloveError> {
        let mut configured = HashSet::new();
        for (topic, deadline) in deadlines {
            if deadline == 0 || configured.contains(&topic) {
                return Err(FoxgloveError::ConfigurationError(format!(
                    "Invalid or duplicate command deadline for {topic}"
                )));
            }
            let limit = self.topics.get_mut(&topic).ok_or_else(|| {
                FoxgloveError::ConfigurationError(format!(
                    "Command deadline topic {topic} is not enabled"
                ))
            })?;
            *limit = Some(deadline);
            configured.insert(topic);
        }
        Ok(self)
    }

    /// Confirms that the application successfully registered the channel before acknowledging it.
    /// The check runs after the standard advertise callback returns.
    #[must_use]
    pub fn with_registration_check(
        mut self,
        check: impl Fn(Client, &ClientChannel) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.registration_check = Some(Box::new(check));
        self
    }

    pub(super) fn requires_deadline(&self, topic: &str) -> bool {
        self.topics.get(topic).is_some_and(Option::is_some)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.topics.is_empty()
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum FreshnessControl {
    CommandFreshness,
    Clock { id: u32 },
}

struct RegisteredCommand {
    sequence: u32,
    max_age_ms: Option<u32>,
}

pub(super) struct CommandSession {
    policy: Arc<CommandFreshnessPolicy>,
    id: u64,
    epoch: Instant,
    // An ID is reserved until the connection ends, including after unadvertise.
    sequence: HashMap<ClientChannelId, Option<RegisteredCommand>>,
}

impl CommandSession {
    pub(super) fn new(policy: Arc<CommandFreshnessPolicy>) -> Option<Self> {
        let mut id = [0; 8];
        rustls::crypto::CryptoProvider::get_default()?
            .secure_random
            .fill(&mut id)
            .ok()?;
        Some(Self {
            policy,
            id: u64::from_be_bytes(id),
            epoch: Instant::now(),
            sequence: HashMap::new(),
        })
    }

    #[cfg(feature = "webtransport")]
    pub(super) fn id(&self) -> u64 {
        self.id
    }

    pub(super) fn ready(&self) -> serde_json::Value {
        serde_json::json!({
            "op": "command_freshness",
            "commandSession": self.id.to_string(),
        })
    }

    pub(super) fn is_reserved(&self, channel: ClientChannelId) -> bool {
        self.sequence.contains_key(&channel)
    }

    pub(super) fn retire(&mut self, channel: ClientChannelId) {
        if let Some(previous) = self.sequence.get_mut(&channel) {
            *previous = None;
        }
    }

    pub(super) fn can_register(&self, channel: &ClientChannel) -> bool {
        self.sequence.len() < MAX_COMMAND_CHANNELS
            && !self.sequence.contains_key(&channel.id)
            && self.policy.topics.contains_key(&channel.topic)
    }

    pub(super) fn register(
        &mut self,
        client: Client,
        channel: &ClientChannel,
    ) -> Option<(u32, Option<u32>)> {
        let max_age_ms = *self.policy.topics.get(&channel.topic)?;
        let accepted = self
            .policy
            .registration_check
            .as_ref()
            .is_none_or(|check| check(client, channel));
        self.sequence.insert(
            channel.id,
            accepted.then_some(RegisteredCommand {
                sequence: 0,
                max_age_ms,
            }),
        );
        accepted.then_some((channel.id.into(), max_age_ms))
    }

    pub(super) fn clock(&self, id: u32) -> Option<serde_json::Value> {
        (id != 0).then(|| {
            serde_json::json!({
                "op": "clock", "id": id, "clock_ms": self.epoch.elapsed().as_millis() as u64,
            })
        })
    }

    pub(super) fn is_command(packet: &[u8]) -> bool {
        packet.first() == Some(&COMMAND_HEADER[0])
    }

    pub(super) fn command<'a>(
        &mut self,
        mut packet: &'a [u8],
        now: Instant,
    ) -> Option<(MessageData<'a>, CommandDeadline)> {
        if packet.len() > MAX_COMMAND_FRAME_SIZE {
            return None;
        }
        if !packet.starts_with(&COMMAND_HEADER) {
            return None;
        }
        packet.advance(COMMAND_HEADER.len());
        let (message, expiry_ms, sequence) = decode_command(packet, self.id)?;
        let previous = self
            .sequence
            .get_mut(&ClientChannelId::new(message.channel_id))?
            .as_mut()?;
        if sequence <= previous.sequence {
            return None;
        }
        let expiry = match (previous.max_age_ms, expiry_ms) {
            (None, 0) => None,
            (Some(limit), expiry_ms) if expiry_ms != 0 => {
                let deadline = self.epoch.checked_add(Duration::from_millis(expiry_ms))?;
                let remaining = deadline.checked_duration_since(now)?;
                if remaining.is_zero() || remaining > Duration::from_millis(limit.into()) {
                    return None;
                }
                Some(deadline)
            }
            _ => return None,
        };
        previous.sequence = sequence;
        Some((message, CommandDeadline(expiry)))
    }

    pub(super) fn deliver(
        &self,
        client: Client,
        channel: &ClientChannel,
        payload: &[u8],
        deadline: &CommandDeadline,
    ) {
        if self.policy.topics.contains_key(&channel.topic) && deadline.is_fresh() {
            (self.policy.handler)(client, channel, payload, deadline);
        }
    }
}

pub(super) fn registration_ack(op: &str, accepted: &[(u32, Option<u32>)]) -> String {
    let channel_ids: Vec<_> = accepted.iter().map(|&(id, _)| id).collect();
    let deadlines: BTreeMap<_, _> = accepted.iter().copied().collect();
    serde_json::json!({"op":op,"channelIds":channel_ids,"deadlinesMs":deadlines}).to_string()
}

fn decode_command(mut packet: &[u8], session: u64) -> Option<(MessageData<'_>, u64, u32)> {
    if packet.len() < 26 || packet.get_u64() != session {
        return None;
    }
    let sequence = packet.get_u32();
    let expiry_ms = packet.get_u64();
    if sequence == 0 || packet.get_u8() != 1 {
        return None;
    }
    Some((
        MessageData::new(packet.get_u32_le(), packet),
        expiry_ms,
        sequence,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_requires_current_session_and_message_data() {
        let mut frame = [0; 26];
        frame[..8].copy_from_slice(&42_u64.to_be_bytes());
        frame[8..12].copy_from_slice(&1_u32.to_be_bytes());
        frame[12..20].copy_from_slice(&100_u64.to_be_bytes());
        frame[20] = 1;
        frame[21..25].copy_from_slice(&7_u32.to_le_bytes());
        frame[25] = 9;
        let (message, expiry_ms, sequence) = decode_command(&frame, 42).expect("command frame");
        assert_eq!(expiry_ms, 100);
        assert_eq!(message, MessageData::new(7, &[9][..]));
        assert_eq!(sequence, 1);
        assert!(decode_command(&frame, 43).is_none());
        frame[20] = 0;
        assert!(decode_command(&frame, 42).is_none());
    }
    #[test]
    fn topic_overrides_apply_per_command_channel() {
        let policy = || {
            CommandFreshnessPolicy::new(
                ["/brief".into(), "/extended".into(), "/default".into()],
                |_, _, _, _| {},
            )
        };
        assert!(
            policy()
                .with_topic_deadlines([("/unknown".into(), 150)])
                .is_err()
        );
        assert!(
            policy()
                .with_topic_deadlines([("/brief".into(), 0)])
                .is_err()
        );
        assert!(
            policy()
                .with_topic_deadlines([("/brief".into(), 60), ("/brief".into(), 70)])
                .is_err()
        );

        let policy = policy()
            .with_topic_deadlines([("/brief".into(), 60), ("/extended".into(), 250)])
            .expect("valid deadlines");
        let now = Instant::now();
        let mut session = CommandSession {
            id: 42,
            epoch: now,
            sequence: ["/brief", "/extended", "/default"]
                .into_iter()
                .enumerate()
                .map(|(index, topic)| {
                    (
                        ClientChannelId::new(index as u32 + 1),
                        Some(RegisteredCommand {
                            sequence: 0,
                            max_age_ms: policy.topics[topic],
                        }),
                    )
                })
                .collect(),
            policy: Arc::new(policy),
        };
        let send = |session: &mut CommandSession, channel, due| {
            let mut frame = [0; 28];
            frame[..2].copy_from_slice(&COMMAND_HEADER);
            frame[2..10].copy_from_slice(&42_u64.to_be_bytes());
            frame[10..14].copy_from_slice(&1_u32.to_be_bytes());
            frame[14..22].copy_from_slice(&u64::to_be_bytes(due));
            frame[22] = 1;
            frame[23..27].copy_from_slice(&u32::to_le_bytes(channel));
            frame[27] = 9;
            session.command(&frame, now).is_some()
        };
        assert!(!send(&mut session, 1, 61));
        assert!(send(&mut session, 1, 60));
        assert!(!send(&mut session, 2, 251));
        assert!(send(&mut session, 2, 250));
        assert!(!send(&mut session, 3, 100));
        assert!(!send(&mut session, 1, 0));
        assert!(send(&mut session, 3, 0));
        assert!(CommandDeadline(None).is_fresh());
    }

    #[tokio::test]
    async fn wss_requires_freshness_for_configured_topics() {
        tokio::time::timeout(Duration::from_secs(5), async {
            use crate::{WebSocketServer, testutil::WebSocketClient, websocket::{Capability, TlsIdentity}};
            use bytes::{BufMut, BytesMut};
            use tokio_tungstenite::tungstenite::Message;

            let invalid = WebSocketServer::new()
                .capabilities([Capability::ClientPublish])
                .command_freshness(CommandFreshnessPolicy::new(["/bench/cmd".into()], |_, _, _, _| {}))
                .start().await;
            assert!(invalid.is_err(), "plaintext WebSocket configured for fresh commands");
            let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).expect("test TLS identity");
            let (received, mut commands) = tokio::sync::mpsc::unbounded_channel();
            let server = WebSocketServer::new()
                .bind("127.0.0.1", 0)
                .tls(TlsIdentity {
                    cert: cert.cert.pem().into_bytes(),
                    key: cert.signing_key.serialize_pem().into_bytes(),
                })
                .capabilities([Capability::ClientPublish])
                .command_freshness(CommandFreshnessPolicy::new(["/bench/cmd".into(), "/bench/open".into()], move |_, _, payload, deadline| {
                    received.send((payload.to_vec(), deadline.is_fresh())).expect("record command");
                }).with_topic_deadlines([("/bench/cmd".into(), 100)]).expect("configured deadline").with_registration_check(|_, channel| channel.schema_name == "test"))
                .start().await.expect("WSS server");
            let mut client = WebSocketClient::connect_secure(format!("127.0.0.1:{}",server.port()), cert.cert)
                .await.expect("WSS session");

            async fn json(client: &mut WebSocketClient) -> serde_json::Value {
                let msg = client.recv_msg().await.expect("server message");
                serde_json::from_str(msg.to_text().expect("text frame")).expect("JSON message")
            }
            assert_eq!(json(&mut client).await["op"], "serverInfo");
            client.send(Message::text(r#"{"op":"command_freshness"}"#)).await.expect("negotiate");
            let ready = json(&mut client).await;
            assert_eq!(ready["op"], "command_freshness");
            let session: u64 = ready["commandSession"].as_str().expect("session").parse().expect("session number");
            client.send(Message::text(r#"{"op":"advertise","channels":[{"id":1,"topic":"/bench/cmd","encoding":"json","schemaName":"test"},{"id":2,"topic":"/bench/cmd","encoding":"json","schemaName":"invalid"},{"id":3,"topic":"/bench/open","encoding":"json","schemaName":"test"}]}"#))
                .await.expect("advertise");
            assert_eq!(json(&mut client).await, serde_json::json!({"op":"command_advertised","channelIds":[1,3],"deadlinesMs":{"1":100,"3":null}}));
            client.send(Message::binary(vec![1,1,0,0,0,b'L'])).await.expect("unversioned command");
            assert_eq!(json(&mut client).await["op"], "status");
            client.send(Message::text(r#"{"op":"clock","id":7}"#)).await.expect("clock");
            let now = json(&mut client).await["clock_ms"].as_u64().expect("server tick");

            let command = |binding, sequence, expires, channel, value| {
                let mut packet = BytesMut::new();
                packet.extend_from_slice(&COMMAND_HEADER);
                packet.put_u64(binding);
                packet.put_u32(sequence);
                packet.put_u64(expires);
                packet.put_u8(1);
                packet.put_u32_le(channel);
                packet.put_u8(value);
                Message::Binary(packet.freeze())
            };
            for bad in [
                command(session,1,now.saturating_sub(1),1,b'E'),
                command(session ^ 1,1,now+95,1,b'S'),
                command(session,1,now+95,2,b'X'),
            ] {
                client.send(bad).await.expect("test rejected command");
            }
            client.send(command(session,1,0,1,b'Z')).await.expect("zero invalid on bounded channel");
            client.send(command(session,2,now+95,1,b'A')).await.expect("fresh command");
            assert_eq!(commands.recv().await, Some((vec![b'A'],true)));
            client.send(command(session,2,now+95,1,b'R')).await.expect("repeated sequence");
            client.send(command(session,1,now+95,1,b'O')).await.expect("older sequence");
            client.send(command(session,3,now+95,1,b'B')).await.expect("next command");
            assert_eq!(commands.recv().await, Some((vec![b'B'],true)));
            client.send(command(session,1,0,3,b'U')).await.expect("unlimited command");
            assert_eq!(commands.recv().await, Some((vec![b'U'],true)));
            assert!(commands.try_recv().is_err());
            client.send(Message::text(r#"{"op":"unadvertise","channelIds":[1]}"#)).await.expect("retire command ID");
            client.send(Message::text(r#"{"op":"advertise","channels":[{"id":1,"topic":"/bench/other","encoding":"json","schemaName":"test"}]}"#)).await.expect("try retargeting a retired ID");
            assert_eq!(json(&mut client).await["op"], "status");
            assert_eq!(json(&mut client).await["channelIds"], serde_json::json!([]));
            client.send(Message::text(r#"{"op":"clock","id":8}"#)).await.expect("fresh clock");
            let tick = json(&mut client).await["clock_ms"].as_u64().expect("server tick");
            client.send(command(session,4,tick+95,1,b'X')).await.expect("try retired channel");
            client.send(Message::text(r#"{"op":"clock","id":9}"#)).await.expect("processing barrier");
            assert_eq!(json(&mut client).await["id"], 9);
            assert!(commands.try_recv().is_err());
            client.close().await.expect("close WSS");
            server.stop().wait().await;
        }).await.expect("WSS freshness integration timeout");
    }
}
