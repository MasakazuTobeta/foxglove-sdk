use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Buf;
use serde::Deserialize;

use super::ws_protocol::client::MessageData;
use super::{Client, ClientChannel, ClientChannelId};

const MAX_COMMAND_AGE: Duration = Duration::from_millis(100);
const MAX_COMMAND_CHANNELS: usize = 64;
const MAX_COMMAND_FRAME_SIZE: usize = 512;
const COMMAND_HEADER: [u8; 2] = [0x43, 5];

/// A monotonic command deadline on the receiving host.
pub struct CommandDeadline(Instant);

impl CommandDeadline {
    /// Tests whether the command can still be applied.
    pub fn is_fresh(&self) -> bool {
        Instant::now() < self.0
    }
}

type RegistrationCheck = dyn Fn(Client, &ClientChannel) -> bool + Send + Sync;

type CommandHandler = dyn Fn(Client, &ClientChannel, &[u8], &CommandDeadline) + Send + Sync;

/// Configures deadline-checked client publications for explicitly permitted topics.
pub struct CommandFreshnessPolicy {
    topics: HashSet<String>,
    handler: Box<CommandHandler>,
    registration_check: Option<Box<RegistrationCheck>>,
}

impl CommandFreshnessPolicy {
    /// Creates a policy from exact topic names and a synchronous publication handler.
    ///
    /// The handler must check the deadline just before applying the command. Ordinary
    /// publication callbacks are not used for these commands.
    pub fn new(
        topics: impl IntoIterator<Item = String>,
        handler: impl Fn(Client, &ClientChannel, &[u8], &CommandDeadline) + Send + Sync + 'static,
    ) -> Self {
        Self {
            topics: topics.into_iter().collect(),
            handler: Box::new(handler),
            registration_check: None,
        }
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

    pub(super) fn protects(&self, topic: &str) -> bool {
        self.topics.contains(topic)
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

pub(super) struct CommandSession {
    policy: Arc<CommandFreshnessPolicy>,
    id: u64,
    epoch: Instant,
    // An ID is reserved until the connection ends, including after unadvertise.
    sequence: HashMap<ClientChannelId, Option<u32>>,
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
            && self.policy.topics.contains(&channel.topic)
    }

    pub(super) fn register(&mut self, client: Client, channel: &ClientChannel) -> bool {
        let accepted = self
            .policy
            .registration_check
            .as_ref()
            .is_none_or(|check| check(client, channel));
        self.sequence.insert(channel.id, accepted.then_some(0));
        accepted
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
        let (message, deadline, sequence) = decode_command(packet, self.id, self.epoch, now)?;
        let previous = self
            .sequence
            .get_mut(&ClientChannelId::new(message.channel_id))?
            .as_mut()?;
        if sequence <= *previous {
            return None;
        }
        *previous = sequence;
        Some((message, deadline))
    }

    pub(super) fn deliver(
        &self,
        client: Client,
        channel: &ClientChannel,
        payload: &[u8],
        deadline: &CommandDeadline,
    ) {
        if self.policy.protects(&channel.topic) && deadline.is_fresh() {
            (self.policy.handler)(client, channel, payload, deadline);
        }
    }
}

fn decode_command(
    mut packet: &[u8],
    session: u64,
    epoch: Instant,
    now: Instant,
) -> Option<(MessageData<'_>, CommandDeadline, u32)> {
    if packet.len() < 26 || packet.get_u64() != session {
        return None;
    }
    let sequence = packet.get_u32();
    let expires = Duration::from_millis(packet.get_u64());
    let deadline = epoch.checked_add(expires)?;
    let remaining = deadline.checked_duration_since(now)?;
    if sequence == 0 || remaining.is_zero() || remaining > MAX_COMMAND_AGE || packet.get_u8() != 1 {
        return None;
    }
    Some((
        MessageData::new(packet.get_u32_le(), packet),
        CommandDeadline(deadline),
        sequence,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_requires_current_session_and_bounded_future_deadline() {
        let now = Instant::now();
        let mut frame = [0; 26];
        frame[..8].copy_from_slice(&42_u64.to_be_bytes());
        frame[8..12].copy_from_slice(&1_u32.to_be_bytes());
        frame[12..20].copy_from_slice(&100_u64.to_be_bytes());
        frame[20] = 1;
        frame[21..25].copy_from_slice(&7_u32.to_le_bytes());
        frame[25] = 9;
        let (message, _, sequence) = decode_command(&frame, 42, now, now).expect("fresh command");
        assert_eq!(message, MessageData::new(7, &[9][..]));
        assert_eq!(sequence, 1);
        assert!(decode_command(&frame, 43, now, now).is_none());
        assert!(decode_command(&frame, 42, now, now + MAX_COMMAND_AGE).is_none());
        frame[19] += 1;
        assert!(decode_command(&frame, 42, now, now).is_none());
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
                .command_freshness(CommandFreshnessPolicy::new(["/bench/cmd".into()], move |_, _, payload, deadline| {
                    received.send((payload.to_vec(), deadline.is_fresh())).expect("record command");
                }).with_registration_check(|_, channel| channel.schema_name == "test"))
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
            client.send(Message::text(r#"{"op":"advertise","channels":[{"id":1,"topic":"/bench/cmd","encoding":"json","schemaName":"test"},{"id":2,"topic":"/bench/cmd","encoding":"json","schemaName":"invalid"}]}"#))
                .await.expect("advertise");
            assert_eq!(json(&mut client).await, serde_json::json!({"op":"command_advertised","channelIds":[1]}));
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
            client.send(command(session,2,now+95,1,b'A')).await.expect("fresh command");
            assert_eq!(commands.recv().await, Some((vec![b'A'],true)));
            client.send(command(session,2,now+95,1,b'R')).await.expect("repeated sequence");
            client.send(command(session,1,now+95,1,b'O')).await.expect("older sequence");
            client.send(command(session,3,now+95,1,b'B')).await.expect("next command");
            assert_eq!(commands.recv().await, Some((vec![b'B'],true)));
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
