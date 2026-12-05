use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Buf;
use serde::Deserialize;
use wtransport::Connection;

use super::ws_protocol::client::MessageData;
use super::{Client, ClientChannel, ClientChannelId};

const MAX_COMMAND_AGE: Duration = Duration::from_millis(100);
const MAX_COMMAND_CHANNELS: usize = 64;
const MAX_DATAGRAM_SIZE: usize = 512;
const COMMAND_HEADER: [u8; 2] = [0x43, 5];

/// A monotonic command deadline on the receiving host.
pub struct WebTransportDeadline(Instant);

impl WebTransportDeadline {
    /// Tests whether the command can still be applied.
    pub fn is_fresh(&self) -> bool {
        Instant::now() < self.0
    }
}

type RegistrationCheck = dyn Fn(Client, &ClientChannel) -> bool + Send + Sync;

type CommandHandler = dyn Fn(Client, &ClientChannel, &[u8], &WebTransportDeadline) + Send + Sync;

/// Configures deadline-checked publications for explicitly permitted topics.
pub struct WebTransportCommands {
    topics: HashSet<String>,
    handler: Box<CommandHandler>,
    registration_check: Option<Box<RegistrationCheck>>,
}

impl WebTransportCommands {
    /// Creates a policy from exact topic names and a synchronous publication handler.
    ///
    /// The handler must check the deadline just before applying the command. Reliable
    /// publication callbacks are not used for these commands.
    pub fn new(
        topics: impl IntoIterator<Item = String>,
        handler: impl Fn(Client, &ClientChannel, &[u8], &WebTransportDeadline) + Send + Sync + 'static,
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

    pub(super) fn is_empty(&self) -> bool {
        self.topics.is_empty()
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Probe {
    Clock { id: u32 },
}

pub(super) struct CommandSession {
    connection: Connection,
    policy: Arc<WebTransportCommands>,
    id: u64,
    epoch: Instant,
    // An ID is reserved until the connection ends, including after unadvertise.
    sequence: HashMap<ClientChannelId, Option<u32>>,
}

impl CommandSession {
    pub(super) fn new(connection: Connection, policy: Arc<WebTransportCommands>) -> Option<Self> {
        let mut id = [0; 8];
        rustls::crypto::CryptoProvider::get_default()?
            .secure_random
            .fill(&mut id)
            .ok()?;
        Some(Self {
            connection,
            policy,
            id: u64::from_be_bytes(id),
            epoch: Instant::now(),
            sequence: HashMap::new(),
        })
    }

    pub(super) fn ready(&self) -> serde_json::Value {
        serde_json::json!({
            "op": "wt_ready",
            "datagramPublish": true,
            "commandSession": self.id.to_string(),
        })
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

    pub(super) async fn receive(&self) -> Option<bytes::Bytes> {
        self.connection
            .receive_datagram()
            .await
            .ok()
            .map(|datagram| datagram.payload())
    }

    pub(super) fn command<'a>(
        &mut self,
        mut packet: &'a [u8],
        now: Instant,
    ) -> Option<(MessageData<'a>, WebTransportDeadline)> {
        if packet.len() > MAX_DATAGRAM_SIZE {
            return None;
        }
        if !packet.starts_with(&COMMAND_HEADER) {
            if let Ok(Probe::Clock { id }) = serde_json::from_slice(packet)
                && id != 0
            {
                let clock_ms = self.epoch.elapsed().as_millis() as u64;
                let reply = format!(r#"{{"op":"clock","id":{id},"clock_ms":{clock_ms}}}"#);
                if let Err(err) = self.connection.send_datagram(reply.as_bytes()) {
                    tracing::debug!("Dropping WebTransport clock response: {err}");
                }
            }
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
        deadline: &WebTransportDeadline,
    ) {
        if deadline.is_fresh() {
            (self.policy.handler)(client, channel, payload, deadline);
        }
    }
}

fn decode_command(
    mut packet: &[u8],
    session: u64,
    epoch: Instant,
    now: Instant,
) -> Option<(MessageData<'_>, WebTransportDeadline, u32)> {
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
        WebTransportDeadline(deadline),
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
}
