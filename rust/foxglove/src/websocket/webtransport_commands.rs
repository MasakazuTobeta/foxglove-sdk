use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use wtransport::Connection;

use super::command_freshness::{CommandSession, FreshnessControl};
use super::ws_protocol::client::MessageData;

/// Policy for deadline-checked WebTransport publications.
pub type WebTransportCommands = super::CommandFreshnessPolicy;
/// Monotonic command deadline shared by WSS and WebTransport.
pub type WebTransportDeadline = super::CommandDeadline;

pub(super) struct DatagramSession {
    connection: Connection,
    pub(super) freshness: CommandSession,
}

impl DatagramSession {
    pub(super) fn new(connection: Connection, policy: Arc<WebTransportCommands>) -> Option<Self> {
        let freshness = CommandSession::new(policy)?;
        Some(Self {
            connection,
            freshness,
        })
    }

    pub(super) fn ready(&self) -> serde_json::Value {
        serde_json::json!({
            "op": "wt_ready",
            "datagramPublish": true,
            "commandSession": self.freshness.id().to_string(),
        })
    }

    pub(super) async fn receive(&self) -> Option<Bytes> {
        self.connection
            .receive_datagram()
            .await
            .ok()
            .map(|datagram| datagram.payload())
    }

    pub(super) fn command<'a>(
        &mut self,
        packet: &'a [u8],
        now: Instant,
    ) -> Option<(MessageData<'a>, WebTransportDeadline)> {
        if CommandSession::is_command(packet) {
            return self.freshness.command(packet, now);
        }
        if packet.len() <= 512
            && let Ok(FreshnessControl::Clock { id }) = serde_json::from_slice(packet)
            && let Some(reply) = self.freshness.clock(id)
            && let Err(err) = self.connection.send_datagram(reply.to_string().as_bytes())
        {
            tracing::debug!("Dropping WebTransport clock response: {err}");
        }
        None
    }
}
