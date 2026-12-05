use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, BytesMut};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::{Message, http::Uri};
use tokio_util::codec::{Decoder, Encoder, Framed};
use tokio_util::sync::CancellationToken;
use wtransport::endpoint::endpoint_side::Server as ServerSide;
use wtransport::stream::BiStream;
use wtransport::{Endpoint, ServerConfig};

use super::WebTransportCommands;
use super::connected_client::Transport;
use super::handshake::Subprotocol;
use super::webtransport_commands::DatagramSession;
use super::{Server, TlsIdentity};
use crate::FoxgloveError;

const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SESSIONS: usize = 32;
const MAX_CONTROL_FRAME: usize = 16 * 1024;
const MAX_AUTH_FRAME: usize = 512;
const TEXT_FRAME: u8 = 1;
const BINARY_FRAME: u8 = 2;

pub(super) type FramedStream = Framed<BiStream, FrameCodec>;

pub(super) struct FrameCodec {
    max_inbound: usize,
}

impl Decoder for FrameCodec {
    type Item = Message;
    type Error = io::Error;

    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Message>> {
        let Some(header) = input.get(..5) else {
            return Ok(None);
        };
        let kind = header[0];
        let length = (&header[1..]).get_u32() as usize;
        if !matches!(kind, TEXT_FRAME | BINARY_FRAME) || length == 0 || length > self.max_inbound {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid WebTransport frame",
            ));
        }
        if input.len() < 5 + length {
            return Ok(None);
        }
        input.advance(5);
        let payload = input.split_to(length).freeze();
        match kind {
            TEXT_FRAME => payload
                .try_into()
                .map(Message::Text)
                .map(Some)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err)),
            BINARY_FRAME => Ok(Some(Message::Binary(payload))),
            _ => unreachable!("frame kind was validated"),
        }
    }
}

impl Encoder<Message> for FrameCodec {
    type Error = io::Error;

    fn encode(&mut self, item: Message, output: &mut BytesMut) -> io::Result<()> {
        let (kind, payload) = match &item {
            Message::Text(text) => (TEXT_FRAME, text.as_bytes()),
            Message::Binary(bytes) => (BINARY_FRAME, bytes.as_ref()),
            Message::Close(_) => return Ok(()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported WebTransport frame",
                ));
            }
        };
        let length = u32::try_from(payload.len()).map_err(io::Error::other)?;
        output.put_u8(kind);
        output.put_u32(length);
        output.extend_from_slice(payload);
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authentication {
    op: String,
    token: String,
}

pub(super) struct Listener {
    endpoint: Endpoint<ServerSide>,
    origin: String,
    token: String,
    commands: Option<Arc<WebTransportCommands>>,
}

impl Listener {
    pub(super) fn new(
        addr: SocketAddr,
        identity: TlsIdentity,
        origin: String,
        token: String,
        commands: Option<WebTransportCommands>,
    ) -> Result<Self, FoxgloveError> {
        let valid_origin = origin.parse::<Uri>().ok().is_some_and(|uri| {
            uri.scheme_str() == Some("https")
                && uri
                    .authority()
                    .is_some_and(|authority| origin == format!("https://{authority}"))
        });
        if !valid_origin
            || token.len() != 64
            || !token.bytes().all(|digit| digit.is_ascii_hexdigit())
        {
            return Err(FoxgloveError::ConfigurationError(
                "WebTransport requires an exact HTTPS origin and a 32-byte hex token".into(),
            ));
        }
        crate::crypto::install_default_crypto_provider();
        let tls_error = |err: rustls::pki_types::pem::Error| {
            FoxgloveError::ConfigurationError(format!("WebTransport TLS: {err}"))
        };
        let certs = CertificateDer::pem_slice_iter(&identity.cert)
            .collect::<Result<Vec<_>, _>>()
            .map_err(tls_error)?;
        let key = PrivateKeyDer::from_pem_slice(&identity.key).map_err(tls_error)?;
        let mut tls =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|err| {
                    FoxgloveError::ConfigurationError(format!("WebTransport TLS: {err}"))
                })?;
        tls.alpn_protocols = vec![wtransport::tls::WEBTRANSPORT_ALPN.to_vec()];
        let config = ServerConfig::builder()
            .with_bind_address(addr)
            .with_custom_tls(tls)
            .build();
        let endpoint = Endpoint::server(config).map_err(FoxgloveError::Bind)?;
        Ok(Self {
            endpoint,
            origin,
            token,
            commands: commands.map(Arc::new),
        })
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub(super) async fn run(self, server: Arc<Server>, cancelled: CancellationToken) {
        let listener = Arc::new(self);
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                () = cancelled.cancelled() => break,
                incoming = listener.endpoint.accept(), if sessions.len() < MAX_SESSIONS => {
                    let listener = Arc::clone(&listener);
                    let server = Arc::clone(&server);
                    sessions.spawn(async move {
                        let connection = timeout(AUTH_TIMEOUT, async {
                            let request = incoming.await.ok()?;
                            if request.path() != "/wt" || request.origin() != Some(listener.origin.as_str()) {
                                request.forbidden().await;
                                return None;
                            }
                            request.accept().await.ok()
                        }).await;
                        let Ok(Some(connection)) = connection else { return };
                        let admitted = timeout(AUTH_TIMEOUT, async {
                            let stream = connection.accept_bi().await.ok()?;
                            let mut stream = Framed::new(BiStream::join(stream), FrameCodec { max_inbound: MAX_AUTH_FRAME });
                            let Message::Text(message) = stream.next().await?.ok()? else {
                                return None;
                            };
                            let auth: Authentication = serde_json::from_str(&message).ok()?;
                            if auth.op != "wt_auth" || !bool::from(auth.token.as_bytes().ct_eq(listener.token.as_bytes())) {
                                return None;
                            }
                            stream.codec_mut().max_inbound = MAX_CONTROL_FRAME;
                            let commands = if let Some(policy) = &listener.commands {
                                Some(Box::new(DatagramSession::new(connection.clone(), Arc::clone(policy))?))
                            } else { None };
                            let ready = commands.as_ref().map_or_else(|| serde_json::json!({"op":"wt_ready"}), |commands| commands.ready());
                            stream.send(Message::text(ready.to_string())).await.ok()?;
                            stream.send(Message::from(&server.server_info(true, commands.is_some()))).await.ok()?;
                            Some((stream, commands))
                        }).await;
                        if let Ok(Some((stream, commands))) = admitted {
                            server.run_client(
                                Transport::WebTransport(Box::new(stream), commands),
                                Subprotocol::V1,
                                connection.remote_address(),
                            ).await;
                        }
                        connection.close(wtransport::VarInt::from_u32(0), b"");
                    });
                }
                Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                    if let Err(err) = result {
                        tracing::error!("WebTransport client task: {err}");
                    }
                }
            }
        }
        listener
            .endpoint
            .close(wtransport::VarInt::from_u32(0), b"server stopped");
        while let Some(result) = sessions.join_next().await {
            if let Err(err) = result {
                tracing::error!("WebTransport client task: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FrameCodec, Framed, Message, SinkExt, StreamExt, timeout};
    use crate::{ChannelBuilder, Context, WebSocketServer, websocket::TlsIdentity};
    use std::time::Duration;
    use wtransport::{ClientConfig, Endpoint, endpoint::ConnectOptions, stream::BiStream};

    #[tokio::test]
    async fn webtransport_subscriptions_and_deadline_commands() {
        timeout(Duration::from_secs(12), async {
            let ctx = Context::new();
            let channel = ChannelBuilder::new("/bench/read")
                .message_encoding("json")
                .context(&ctx)
                .build_raw()
                .expect("test channel");
            let server = WebSocketServer::new()
                .bind("127.0.0.1", 0)
                .context(&ctx)
                .capabilities([crate::websocket::Capability::ClientPublish])
                .start()
                .await
                .expect("WebSocket listener");
            let certificate = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])
                .expect("test certificate");
            let mut roots = rustls::RootCertStore::empty();
            roots.add(certificate.cert.der().clone()).expect("test root");
            let mut tls = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![wtransport::tls::WEBTRANSPORT_ALPN.to_vec()];
            let origin = "https://bench.test";
            let token = "a".repeat(64);
            let address = server.start_webtransport(
                "127.0.0.1:0".parse().expect("test UDP address"),
                TlsIdentity {
                    cert: certificate.cert.pem().into_bytes(),
                    key: certificate.signing_key.serialize_pem().into_bytes(),
                },
                origin.into(),
                token.clone(),
            ).expect("WebTransport listener");
            let endpoint = Endpoint::client(ClientConfig::builder()
                .with_bind_default().with_custom_tls(tls).build()).expect("WebTransport client");
            let url = format!("https://{address}/wt");
            let options = |origin| ConnectOptions::builder(&url).add_header("origin", origin).build();
            assert!(endpoint.connect(options("https://wrong.test")).await.is_err());

            let rejected = endpoint.connect(options(origin)).await.expect("session");
            let mut rejected_stream = Framed::new(
                BiStream::join(rejected.open_bi().await.expect("open stream").await.expect("stream")),
                FrameCodec { max_inbound: 1 << 20 },
            );
            rejected_stream.send(Message::text(r#"{"op":"wt_auth","token":"wrong"}"#))
                .await.expect("send invalid token");
            assert!(!matches!(rejected_stream.next().await, Some(Ok(_))));
            assert_eq!(server.client_count(), 0);

            let client = endpoint.connect(options(origin)).await.expect("session");
            let mut stream = Framed::new(
                BiStream::join(client.open_bi().await.expect("open stream").await.expect("stream")),
                FrameCodec { max_inbound: 1 << 20 },
            );
            stream.send(Message::text(serde_json::json!({"op":"wt_auth","token":&token}).to_string()))
                .await.expect("authenticate");
            async fn json(stream: &mut super::FramedStream) -> serde_json::Value {
                let message = stream.next().await.expect("server message").expect("valid frame");
                serde_json::from_str(message.to_text().expect("text message")).expect("JSON message")
            }
            assert_eq!(json(&mut stream).await["op"], "wt_ready");
            let info = json(&mut stream).await;
            assert_eq!(info["op"], "serverInfo");
            assert_eq!(info["capabilities"], serde_json::json!([]));
            let advertise = json(&mut stream).await;
            assert_eq!(advertise["channels"][0]["topic"], "/bench/read");
            stream.send(Message::text(serde_json::json!({
                "op":"subscribe","subscriptions":[{"id":7,"channelId":advertise["channels"][0]["id"]}],
            }).to_string())).await.expect("subscribe");
            stream.send(Message::text(r#"{"op":"advertise","channels":[{"id":1,"topic":"/bench/command","encoding":"json","schemaName":"test"}]}"#))
                .await.expect("test read-only policy");
            assert_eq!(json(&mut stream).await["op"], "status");
            channel.log(b"123");
            let data = stream.next().await.expect("topic data").expect("valid frame");
            let Message::Binary(data) = data else { panic!("expected binary topic data") };
            assert_eq!(&data[13..], b"123");
            client.close(wtransport::VarInt::from_u32(0), b"");
            server.stop().wait().await;

            let commands_context = Context::new();
            let server = WebSocketServer::new()
                .bind("127.0.0.1", 0)
                .context(&commands_context)
                .capabilities([crate::websocket::Capability::ClientPublish])
                .start().await.expect("command server");
            let (observed, mut receipts) = tokio::sync::mpsc::unbounded_channel();
            let policy = crate::websocket::WebTransportCommands::new(
                ["/bench/command".into(), "/bench/open".into()],
                move |_, channel, data, deadline| {
                    assert!(["/bench/command", "/bench/open"].contains(&channel.topic.as_str()));
                    observed.send((data.to_vec(), deadline.is_fresh())).expect("command evidence");
                },
            ).with_topic_deadlines([("/bench/command".into(), 100)]).expect("configured deadline").with_registration_check(|_, channel| channel.schema_name != "invalid");
            let address = server.start_webtransport_with_commands(
                "127.0.0.1:0".parse().expect("command address"),
                TlsIdentity { cert: certificate.cert.pem().into_bytes(), key: certificate.signing_key.serialize_pem().into_bytes() },
                origin.into(), token.clone(), policy,
            ).expect("command listener");
            let client = endpoint.connect(
                ConnectOptions::builder(format!("https://{address}/wt")).add_header("origin", origin).build(),
            ).await.expect("command session");
            let mut stream = Framed::new(
                BiStream::join(client.open_bi().await.expect("open stream").await.expect("command stream")),
                FrameCodec { max_inbound: 1 << 20 },
            );
            stream.send(Message::text(serde_json::json!({"op":"wt_auth","token":token}).to_string()))
                .await.expect("command authentication");
            let ready = json(&mut stream).await;
            assert_eq!(ready["datagramPublish"], true);
            let session: u64 = ready["commandSession"].as_str().expect("session binding").parse().expect("session id");
            assert_eq!(json(&mut stream).await["capabilities"], serde_json::json!(["clientPublish"]));
            stream.send(Message::text(r#"{"op":"advertise","channels":[{"id":1,"topic":"/bench/command","encoding":"json","schemaName":"test"},{"id":2,"topic":"/bench/denied","encoding":"json","schemaName":"test"},{"id":3,"topic":"/bench/command","encoding":"json","schemaName":"invalid"},{"id":4,"topic":"/bench/open","encoding":"json","schemaName":"test"}]}"#))
                .await.expect("register channels");
            assert_eq!(json(&mut stream).await, serde_json::json!({"op":"wt_advertised","channelIds":[1,4],"deadlinesMs":{"1":100,"4":null}}));

            use bytes::{BufMut, BytesMut};
            let payload = bytes::Bytes::from_static(&[1, 1, 0, 0, 0, b'R']);
            stream.send(Message::Binary(payload)).await.expect("reliable message");
            assert_eq!(json(&mut stream).await["op"], "status");

            client.send_datagram(br#"{"op":"clock","id":1}"#).expect("clock probe");
            let clock = client.receive_datagram().await.expect("clock reply");
            let clock: serde_json::Value = serde_json::from_slice(&clock).expect("clock JSON");
            let tick = clock["clock_ms"].as_u64().expect("clock tick");
            let send_command = |session, seq, expiry, channel, value| {
                let mut packet = BytesMut::new();
                packet.extend_from_slice(&[0x43, 5]);
                packet.put_u64(session);
                packet.put_u32(seq);
                packet.put_u64(expiry);
                packet.put_u8(1);
                packet.put_u32_le(channel);
                packet.put_u8(value);
                client.send_datagram(&packet).expect("send command datagram");
            };
            send_command(session, 1, tick.saturating_sub(1), 1, b'E');
            send_command(session ^ 1, 1, tick + 95, 1, b'S');
            send_command(session, 1, tick + 95, 2, b'D');
            send_command(session, 1, tick + 95, 3, b'I');
            send_command(session, 1, 0, 1, b'Z');
            send_command(session, 2, tick + 95, 1, b'A');
            assert_eq!(receipts.recv().await, Some((vec![b'A'], true)));
            send_command(session, 1, tick + 95, 1, b'O');
            send_command(session, 2, tick + 95, 1, b'R');
            send_command(session, 3, tick + 95, 1, b'B');
            assert_eq!(receipts.recv().await, Some((vec![b'B'], true)));
            send_command(session, 1, 0, 4, b'U');
            assert_eq!(receipts.recv().await, Some((vec![b'U'], true)));
            assert!(receipts.try_recv().is_err());

            stream.send(Message::text(r#"{"op":"unadvertise","channelIds":[1]}"#)).await.expect("retire channel");
            stream.send(Message::text(r#"{"op":"advertise","channels":[{"id":1,"topic":"/bench/command","encoding":"json","schemaName":"test"}]}"#))
                .await.expect("attempt to reuse ID");
            assert_eq!(json(&mut stream).await, serde_json::json!({"op":"wt_advertised","channelIds":[],"deadlinesMs":{}}));
            client.close(wtransport::VarInt::from_u32(0), b"");
            server.stop().wait().await;
        }).await.expect("WebTransport integration timeout");
    }
}
