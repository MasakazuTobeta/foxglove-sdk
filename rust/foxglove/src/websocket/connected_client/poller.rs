use std::fmt::Display;

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use crate::websocket::Status;
use crate::websocket::streams::ServerStream;

use super::{ConnectedClient, ShutdownReason};
#[cfg(feature = "webtransport")]
use crate::websocket::webtransport_commands::DatagramSession;

pub(in crate::websocket) enum Transport {
    WebSocket(Box<WebSocketStream<ServerStream<TcpStream>>>),
    #[cfg(feature = "webtransport")]
    WebTransport(
        Box<crate::websocket::webtransport::FramedStream>,
        Option<Box<DatagramSession>>,
    ),
}

impl Transport {
    pub(super) fn is_webtransport(&self) -> bool {
        !matches!(self, Self::WebSocket(_))
    }

    pub(super) fn permits_datagrams(&self) -> bool {
        #[cfg(feature = "webtransport")]
        if matches!(self, Self::WebTransport(_, Some(_))) {
            return true;
        }
        false
    }
}

#[derive(Default)]
pub(super) struct Inbound {
    #[cfg(feature = "websocket-tls")]
    pub(super) freshness: Option<crate::websocket::command_freshness::CommandSession>,
    #[cfg(feature = "webtransport")]
    pub(super) commands: Option<Box<DatagramSession>>,
}

impl Inbound {
    async fn datagram(&self) -> Option<bytes::Bytes> {
        #[cfg(feature = "webtransport")]
        if let Some(commands) = &self.commands {
            return commands.receive().await;
        }
        std::future::pending().await
    }
}

/// A poller for a connected client.
///
/// The poller is responsible for:
/// - Sending messages (from `data_plane` and `control_plane`) to the WebSocket.
/// - Receiving messages from the WebSocket and invoking [`ConnectedClient::handle_message`].
/// - Waiting for a shutdown signal, and closing the WebSocket.
pub(super) struct Poller {
    transport: Transport,
    data_plane_rx: flume::Receiver<Message>,
    control_plane_rx: flume::Receiver<Message>,
    shutdown_rx: oneshot::Receiver<ShutdownReason>,
}

impl Poller {
    /// Creates a new poller.
    pub fn new(
        transport: Transport,
        data_plane_rx: flume::Receiver<Message>,
        control_plane_rx: flume::Receiver<Message>,
        shutdown_rx: oneshot::Receiver<ShutdownReason>,
    ) -> Self {
        Self {
            transport,
            data_plane_rx,
            control_plane_rx,
            shutdown_rx,
        }
    }

    /// Runs the main poll loop for a WebSocket connection.
    pub async fn run(self, client: &ConnectedClient) {
        match self.transport {
            Transport::WebSocket(stream) => {
                Self::run_transport(
                    *stream,
                    Inbound::default(),
                    client,
                    self.control_plane_rx,
                    self.data_plane_rx,
                    self.shutdown_rx,
                )
                .await
            }
            #[cfg(feature = "webtransport")]
            Transport::WebTransport(stream, commands) => {
                Self::run_transport(
                    *stream,
                    Inbound {
                        commands,
                        ..Default::default()
                    },
                    client,
                    self.control_plane_rx,
                    self.data_plane_rx,
                    self.shutdown_rx,
                )
                .await
            }
        }
    }

    async fn run_transport<T, E>(
        transport: T,
        mut inbound: Inbound,
        client: &ConnectedClient,
        control_plane_rx: flume::Receiver<Message>,
        data_plane_rx: flume::Receiver<Message>,
        shutdown_rx: oneshot::Receiver<ShutdownReason>,
    ) where
        T: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin,
        E: Display,
    {
        let addr = client.addr();
        let (mut ws_tx, mut ws_rx) = transport.split();

        // Handle messages received from the WebSocket.
        let ws_rx_loop = async {
            loop {
                let msg = tokio::select! {
                    msg = ws_rx.next() => msg,
                    datagram = inbound.datagram() => {
                        let Some(_datagram) = datagram else { break; };
                        #[cfg(feature = "webtransport")]
                        if let Some(commands) = &mut inbound.commands {
                            client.handle_datagram(commands, &_datagram);
                        }
                        continue;
                    }
                };
                match msg {
                    None | Some(Ok(Message::Close(_))) => break,
                    Some(Ok(msg)) => client.handle_message(msg, &mut inbound),
                    Some(Err(err)) => tracing::error!("Error receiving from client {addr}: {err}"),
                }
            }
            tracing::info!("Connection closed by client {addr}");
            ShutdownReason::ClientDisconnected
        };

        // Send messages from queues to the WebSocket.
        let ws_tx_loop = async {
            while let Ok(msg) = tokio::select! {
                msg = control_plane_rx.recv_async() => msg,
                msg = data_plane_rx.recv_async() => msg,
            } {
                if let Err(err) = ws_tx.send(msg).await {
                    tracing::error!("Error sending message to client {addr}: {err}");
                }
            }
            unreachable!("ConnectedClient holds queues");
        };

        // Run send and receive loops concurrently.
        let reason = tokio::select! {
            _ = ws_tx_loop => unreachable!("ConnectedClient holds queues"),
            r = ws_rx_loop => r,
            r = shutdown_rx => r.expect("ConnectedClient sends before dropping sender"),
        };

        // Send final messages, as appropriate.
        match reason {
            ShutdownReason::ClientDisconnected => (),
            ShutdownReason::ServerStopped => {
                ws_tx.send(Message::Close(None)).await.ok();
            }
            ShutdownReason::ControlPlaneQueueFull => {
                let status = Status::error(
                    "Disconnected because the message backlog on the server is full. \
                    The backlog size is configurable in the server setup.",
                );
                ws_tx.send(Message::from(&status)).await.ok();
                ws_tx.send(Message::Close(None)).await.ok();
            }
        }
    }
}
