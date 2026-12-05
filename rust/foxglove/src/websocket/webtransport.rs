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

use super::connected_client::Transport;
use super::handshake::Subprotocol;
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
}

impl Listener {
    pub(super) fn new(
        addr: SocketAddr,
        identity: TlsIdentity,
        origin: String,
        token: String,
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
                            stream.send(Message::text(r#"{"op":"wt_ready"}"#)).await.ok()?;
                            stream.send(Message::from(&server.server_info(true))).await.ok()?;
                            Some(stream)
                        }).await;
                        if let Ok(Some(stream)) = admitted {
                            server.run_client(
                                Transport::WebTransport(Box::new(stream)),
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
    async fn webtransport_subscription_and_authorization() {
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
            stream.send(Message::text(serde_json::json!({"op":"wt_auth","token":token}).to_string()))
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
        }).await.expect("WebTransport integration timeout");
    }
}
