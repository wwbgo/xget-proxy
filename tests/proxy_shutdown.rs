use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use xget_proxy::ca::CertAuthority;
use xget_proxy::config::{ForwardProxyConfig, RoutingConfig, XgetConfig};
use xget_proxy::proxy_http::{bind_forward_proxy, serve_forward_proxy};
use xget_proxy::proxy_transparent::{serve_transparent_proxy, TransparentListeners};
use xget_proxy::router::Router;
use xget_proxy::stats::ProxyStats;
use xget_proxy::upstream::UpstreamEngine;

const LIMIT: Duration = Duration::from_secs(3);

struct Fixture {
    ca: Arc<CertAuthority>,
    engine: Arc<UpstreamEngine>,
    dir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "xget-shutdown-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let ca = Arc::new(CertAuthority::generate_and_save(&dir).unwrap());
        let cfg = XgetConfig::default();
        let router = Arc::new(Router::from_config(&RoutingConfig::default(), &cfg.nodes));
        let engine =
            Arc::new(UpstreamEngine::new(cfg, router, Arc::new(ProxyStats::default())).unwrap());
        Self { ca, engine, dir }
    }

    async fn transparent(
        &self,
        rx: watch::Receiver<bool>,
    ) -> (
        std::net::SocketAddr,
        std::net::SocketAddr,
        JoinHandle<anyhow::Result<()>>,
    ) {
        // Construct ephemeral listeners directly: http_port=0 disables optional HTTP in the binder.
        let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = https_listener.local_addr().unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let listeners = TransparentListeners {
            https_listener,
            https_addr,
            http_listener: Some(http_listener),
            http_addr: Some(http_addr),
        };
        (
            https_addr,
            http_addr,
            tokio::spawn(serve_transparent_proxy(
                listeners,
                self.engine.clone(),
                self.ca.clone(),
                rx,
            )),
        )
    }

    async fn trusted_tls(&self, stream: TcpStream) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(self.ca.ca_cert_pem())) {
            roots.add(cert.unwrap()).unwrap();
        }
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        timeout(
            LIMIT,
            tokio_rustls::TlsConnector::from(Arc::new(config)).connect(
                rustls_pki_types::ServerName::try_from("github.com").unwrap(),
                stream,
            ),
        )
        .await
        .expect("TLS handshake timed out")
        .expect("proxy certificate must validate against the test CA")
    }

    async fn forward(
        &self,
        rx: watch::Receiver<bool>,
    ) -> (std::net::SocketAddr, JoinHandle<anyhow::Result<()>>) {
        let cfg = ForwardProxyConfig {
            enabled: true,
            listen_addr: "127.0.0.1:0".into(),
            passthrough_proxy: None,
        };
        let (listener, state) = bind_forward_proxy(cfg, self.engine.clone(), self.ca.clone())
            .await
            .unwrap();
        let addr = state.bound_addr;
        (addr, tokio::spawn(serve_forward_proxy(listener, state, rx)))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn first_history_event(fixture: &Fixture) -> serde_json::Value {
    timeout(LIMIT, async {
        loop {
            if let Some(entry) = fixture.engine.history.snapshot().first() {
                return serde_json::to_value(entry).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the proxy did not record the event")
}

#[tokio::test]
async fn plain_http_history_records_response_without_query_string() {
    let fixture = Fixture::new();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let (addr, task) = fixture.forward(rx).await;
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(format!("GET http://{target}/file?token=fixture HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
    let (mut upstream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
    read_until(&mut upstream, b"\r\n\r\n").await;
    upstream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
    assert!(read_until(&mut client, b"\r\n\r\n").await.starts_with(b"HTTP/1.1 204"));

    let event = first_history_event(&fixture).await;
    assert_eq!(event["method"], "GET");
    assert_eq!(event["path"], "/file");
    assert_eq!(event["status"], 204);
    assert_eq!(event["route"], "direct");
    tx.send(true).unwrap();
    join_server(task).await;
}

#[tokio::test]
async fn connect_history_records_established_tunnel_without_http_status_or_content() {
    let fixture = Fixture::new();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let (addr, task) = fixture.forward(rx).await;
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
    assert!(read_until(&mut client, b"\r\n\r\n").await.starts_with(b"HTTP/1.1 200"));
    let (mut upstream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
    client.write_all(b"opaque bytes").await.unwrap();
    read_until(&mut upstream, b"opaque bytes").await;

    let event = first_history_event(&fixture).await;
    assert_eq!(event["method"], "CONNECT");
    assert_eq!(event["host"], target.ip().to_string());
    assert_eq!(event["path"], "");
    assert_eq!(event["route"], "tunnel");
    assert_eq!(event.get("status"), Some(&serde_json::Value::Null));
    assert_eq!(event.get("error"), Some(&serde_json::Value::Null));
    assert!(!event.to_string().contains("opaque bytes"));
    tx.send(true).unwrap();
    join_server(task).await;
}

#[tokio::test]
async fn failed_passthrough_connection_has_error_without_http_status() {
    let fixture = Fixture::new();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", upstream.local_addr().unwrap());
    let cfg = ForwardProxyConfig { passthrough_proxy: Some(proxy), listen_addr: "127.0.0.1:0".into(), ..ForwardProxyConfig::default() };
    let (listener, state) = bind_forward_proxy(cfg, fixture.engine.clone(), fixture.ca.clone()).await.unwrap();
    let addr = state.bound_addr;
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_forward_proxy(listener, state, rx));
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n").await.unwrap();
    assert!(read_until(&mut client, b"\r\n\r\n").await.starts_with(b"HTTP/1.1 200"));
    let (mut chained_proxy, _) = timeout(LIMIT, upstream.accept()).await.unwrap().unwrap();
    read_until(&mut chained_proxy, b"\r\n\r\n").await;
    chained_proxy.write_all(b"HTTP/1.1 502 fixture-private-message\r\n\r\n").await.unwrap();
    let event = first_history_event(&fixture).await;
    assert_eq!(event["route"], "tunnel");
    assert_eq!(event.get("status"), Some(&serde_json::Value::Null));
    assert!(event["error"].is_string());
    assert!(!event.to_string().contains("fixture-private-message"));
    tx.send(true).unwrap();
    join_server(task).await;
}

#[tokio::test]
async fn forward_tls_handshake_failure_is_visible_without_http_status() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (addr, task) = fixture.forward(rx).await;
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n").await.unwrap();
    assert!(read_until(&mut client, b"\r\n\r\n").await.starts_with(b"HTTP/1.1 200"));
    assert_untrusted_handshake(client).await;

    let event = first_history_event(&fixture).await;
    assert_eq!(event["host"], "github.com");
    assert_eq!(event["route"], "tls");
    assert_eq!(event.get("status"), Some(&serde_json::Value::Null));
    assert_eq!(event["error"], "客户端不信任代理 Root CA");
    tx.send(true).unwrap();
    join_server(task).await;
}

#[tokio::test]
async fn transparent_tls_handshake_failure_is_visible_without_http_status() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (addr, _, task) = fixture.transparent(rx).await;
    assert_untrusted_handshake(TcpStream::connect(addr).await.unwrap()).await;

    let event = first_history_event(&fixture).await;
    assert_eq!(event["host"], "github.com");
    assert_eq!(event["route"], "tls");
    assert_eq!(event.get("status"), Some(&serde_json::Value::Null));
    assert_eq!(event["error"], "客户端不信任代理 Root CA");
    tx.send(true).unwrap();
    join_server(task).await;
}

#[tokio::test]
async fn idle_zero_byte_tls_close_does_not_pollute_history_while_partial_hello_eof_is_reported() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (addr, _, task) = fixture.transparent(rx).await;

    // 1. Browser speculative preconnect closed cleanly with 0 bytes must NOT create a TLS failure entry.
    let mut idle = TcpStream::connect(addr).await.unwrap();
    idle.shutdown().await.unwrap();
    drop(idle);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        fixture.engine.history.snapshot().is_empty(),
        "0-byte speculative preconnect close should not record a TLS error, got: {:?}",
        fixture.engine.history.snapshot()
    );

    // 2. Truncated ClientHello (sent partial TLS record then closed) MUST still be reported.
    let mut partial = TcpStream::connect(addr).await.unwrap();
    partial.write_all(&[22, 3, 1, 0, 100, 1]).await.unwrap();
    partial.shutdown().await.unwrap();
    let event = first_history_event(&fixture).await;
    assert_eq!(event["route"], "tls");
    assert_eq!(event["error"], "客户端在 TLS 握手完成前关闭连接");
    tx.send(true).unwrap();
    join_server(task).await;
}

#[tokio::test]
async fn forward_idle_zero_byte_connect_close_does_not_pollute_history_while_partial_and_post_hello_eof_are_reported() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (addr, task) = fixture.forward(rx).await;

    // 1. 0-byte idle CONNECT tunnel close must NOT pollute history.
    {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
            .await
            .unwrap();
        assert!(read_until(&mut client, b"\r\n\r\n")
            .await
            .starts_with(b"HTTP/1.1 200"));
        client.shutdown().await.unwrap();
        drop(client);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            fixture.engine.history.snapshot().is_empty(),
            "0-byte idle CONNECT tunnel close should not record a TLS error, got: {:?}",
            fixture.engine.history.snapshot()
        );
    }

    // 2. Partial ClientHello EOF must report pre-handshake close.
    {
        let mut partial = TcpStream::connect(addr).await.unwrap();
        partial
            .write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
            .await
            .unwrap();
        assert!(read_until(&mut partial, b"\r\n\r\n")
            .await
            .starts_with(b"HTTP/1.1 200"));
        partial.write_all(&[22, 3, 1, 0, 100, 1]).await.unwrap();
        partial.shutdown().await.unwrap();
        let event = first_history_event(&fixture).await;
        assert_eq!(event["route"], "tls");
        assert_eq!(event["error"], "客户端在 TLS 握手完成前关闭连接");
        fixture.engine.history.clear();
    }

    // 3. Full ClientHello followed by abrupt EOF after receiving server Certificate (Schannel/Node untrusted CA pattern)
    // must hint at untrusted Root CA.
    {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
            .await
            .unwrap();
        assert!(read_until(&mut tcp, b"\r\n\r\n")
            .await
            .starts_with(b"HTTP/1.1 200"));
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let mut conn = rustls::ClientConnection::new(
            client_cfg,
            rustls_pki_types::ServerName::try_from("github.com").unwrap(),
        )
        .unwrap();
        let mut hello = Vec::new();
        conn.write_tls(&mut hello).unwrap();
        tcp.write_all(&hello).await.unwrap();
        // Wait for server to send ServerHello + Certificate, then close without sending Finished/Alert.
        let mut server_flight = [0u8; 256];
        let n = timeout(LIMIT, tcp.read(&mut server_flight))
            .await
            .expect("server did not respond to ClientHello")
            .unwrap();
        assert!(n > 0);
        tcp.shutdown().await.unwrap();
        drop(tcp);

        let event = first_history_event(&fixture).await;
        assert_eq!(event["route"], "tls");
        assert!(
            event["error"].as_str().unwrap_or("").contains("Root CA"),
            "post-ClientHello EOF should hint at Root CA rejection, got: {event}"
        );
    }

    tx.send(true).unwrap();
    join_server(task).await;
}

#[tokio::test]
async fn forward_connect_tunnels_support_tls_session_resumption() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (addr, task) = fixture.forward(rx).await;

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(fixture.ca.ca_cert_pem())) {
        roots.add(cert.unwrap()).unwrap();
    }
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = tokio_rustls::TlsConnector::from(client_cfg);

    // First TLS connection establishes session & receives TLS 1.3 NewSessionTicket.
    // Use an authority-userinfo request so the proxy responds locally (403) without any external network access.
    {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
            .await
            .unwrap();
        assert!(read_until(&mut tcp, b"\r\n\r\n")
            .await
            .starts_with(b"HTTP/1.1 200"));
        let mut tls = connector
            .connect(
                rustls_pki_types::ServerName::try_from("github.com").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls.write_all(
            b"GET http://synthetic:unused@github.com/org/repo HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let response = read_until(&mut tls, b"\r\n\r\n").await;
        assert!(
            response.starts_with(b"HTTP/1.1 403"),
            "expected local 403 without hitting upstream network, got: {}",
            String::from_utf8_lossy(&response)
        );
    }

    // Second TLS connection on a new CONNECT tunnel must resume the session (shared ticketer/cache).
    {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
            .await
            .unwrap();
        assert!(read_until(&mut tcp, b"\r\n\r\n")
            .await
            .starts_with(b"HTTP/1.1 200"));
        let tls = connector
            .connect(
                rustls_pki_types::ServerName::try_from("github.com").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed),
            "second CONNECT tunnel should resume TLS session via shared CertAuthority ticketer/cache"
        );
    }

    tx.send(true).unwrap();
    join_server(task).await;
}

async fn assert_untrusted_handshake(stream: TcpStream) {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let result = timeout(LIMIT, tokio_rustls::TlsConnector::from(Arc::new(config)).connect(
        rustls_pki_types::ServerName::try_from("github.com").unwrap(), stream,
    )).await.expect("TLS handshake timed out");
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
}

async fn read_until<R: AsyncRead + Unpin>(stream: &mut R, suffix: &[u8]) -> Vec<u8> {
    timeout(LIMIT, async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(suffix) {
            let mut byte = [0];
            stream
                .read_exact(&mut byte)
                .await
                .expect("connection ended before expected bytes");
            bytes.push(byte[0]);
            assert!(bytes.len() < 64 * 1024, "unexpected response size");
        }
        bytes
    })
    .await
    .expect("timed out waiting for bytes")
}

async fn assert_closed<R: AsyncRead + Unpin>(stream: &mut R) {
    let mut byte = [0];
    let result = timeout(LIMIT, stream.read(&mut byte))
        .await
        .expect("shutdown left a connection alive");
    assert!(
        matches!(result, Ok(0) | Err(_)),
        "received data after shutdown: {result:?}"
    );
}

async fn join_server(task: JoinHandle<anyhow::Result<()>>) {
    timeout(LIMIT, task)
        .await
        .expect("server did not stop")
        .unwrap()
        .unwrap();
}

async fn wait_for_requests(fixture: &Fixture, count: u64) {
    timeout(LIMIT, async {
        while fixture.engine.stats.snapshot().requests_total < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("accepted request never reached the handler");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_shutdown_joins_http2_request_tasks() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (_, http, task) = fixture.transparent(rx).await;
    let stream = TcpStream::connect(http).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    let driver = tokio::spawn(connection);
    let body = http_body_util::StreamBody::new(futures_util::stream::pending::<
        Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>,
    >());
    let request = hyper::Request::post("http://github.com/org/repo/git-upload-pack")
        .header("content-type", "application/x-git-upload-pack-request")
        .body(body)
        .unwrap();
    let response = sender.send_request(request);
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => panic!("incomplete request unexpectedly completed: {result:?}"),
        _ = wait_for_requests(&fixture, 1) => {}
    }
    tx.send(true).unwrap();
    join_server(task).await;
    assert_eq!(
        Arc::strong_count(&fixture.engine),
        1,
        "HTTP/2 stream tasks must be joined before serve returns"
    );
    drop(sender);
    driver.abort();
    let _ = driver.await;
}

#[tokio::test]
async fn transparent_shutdown_joins_plain_trusted_tls_and_incomplete_handshake_connections() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (https, http, task) = fixture.transparent(rx).await;
    let mut plain = TcpStream::connect(http).await.unwrap();
    let mut tls = fixture
        .trusted_tls(TcpStream::connect(https).await.unwrap())
        .await;
    let mut handshaking = TcpStream::connect(https).await.unwrap();
    // A single TLS record prefix keeps the handshake waiting for the rest of the record.
    handshaking.write_all(&[22, 3, 1, 0, 100, 1]).await.unwrap();
    let request = b"POST /org/repo/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: 100\r\n\r\nlive";
    plain.write_all(request).await.unwrap();
    tls.write_all(request).await.unwrap();
    wait_for_requests(&fixture, 2).await;

    tx.send(true).unwrap();
    join_server(task).await;
    assert_closed(&mut plain).await;
    assert_closed(&mut tls).await;
    assert_closed(&mut handshaking).await;
    assert_eq!(
        Arc::strong_count(&fixture.engine),
        1,
        "transparent workers must be joined"
    );
    assert_eq!(
        Arc::strong_count(&fixture.ca),
        1,
        "TLS acceptor and handshakes must be dropped"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_stops_when_shutdown_sender_is_dropped() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (_, _, mut task) = fixture.transparent(rx).await;
    drop(tx);
    let result = timeout(LIMIT, &mut task).await;
    task.abort();
    result
        .expect("closed transparent watch channel must stop both listeners")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn transparent_stops_for_an_initially_true_shutdown() {
    let fixture = Fixture::new();
    let (_tx, rx) = watch::channel(true);
    let (_, _, mut task) = fixture.transparent(rx).await;
    let result = timeout(LIMIT, &mut task).await;
    task.abort();
    result
        .expect("initial shutdown must stop both transparent listeners")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn forward_shutdown_joins_trusted_mitm_and_incomplete_tls_tunnels() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (addr, task) = fixture.forward(rx).await;
    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
        .await
        .unwrap();
    assert!(read_until(&mut client, b"\r\n\r\n")
        .await
        .starts_with(b"HTTP/1.1 200"));
    let mut tls = fixture.trusted_tls(client).await;
    tls.write_all(b"POST /org/repo/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: 100\r\n\r\nlive").await.unwrap();
    wait_for_requests(&fixture, 1).await;
    let mut pending = TcpStream::connect(addr).await.unwrap();
    pending
        .write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
        .await
        .unwrap();
    read_until(&mut pending, b"\r\n\r\n").await;

    tx.send(true).unwrap();
    join_server(task).await;
    assert_closed(&mut tls).await;
    assert_closed(&mut pending).await;
    assert_eq!(Arc::strong_count(&fixture.engine), 1);
    assert_eq!(Arc::strong_count(&fixture.ca), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_stops_when_shutdown_sender_is_dropped() {
    let fixture = Fixture::new();
    let (tx, rx) = watch::channel(false);
    let (_, mut task) = fixture.forward(rx).await;
    drop(tx);
    let result = timeout(LIMIT, &mut task).await;
    task.abort();
    result
        .expect("closed watch channel must stop the server, not spin")
        .unwrap()
        .unwrap();
    assert_eq!(Arc::strong_count(&fixture.engine), 1);
}

#[tokio::test]
async fn forward_stops_for_an_initially_true_shutdown() {
    let fixture = Fixture::new();
    let (_tx, rx) = watch::channel(true);
    let (_, mut task) = fixture.forward(rx).await;
    let result = timeout(LIMIT, &mut task).await;
    task.abort();
    result
        .expect("an already-true shutdown must stop the server")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn forward_shutdown_closes_connect_tunnel_on_both_ends() {
    let fixture = Fixture::new();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (tx, rx) = watch::channel(false);
    let (addr, task) = fixture.forward(rx).await;
    let mut client = TcpStream::connect(addr).await.unwrap();
    let target = origin.local_addr().unwrap();
    client
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let response = read_until(&mut client, b"\r\n\r\n").await;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    let (mut upstream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut bytes = [0; 4];
    timeout(LIMIT, upstream.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes, b"ping");
    upstream.write_all(b"pong").await.unwrap();
    timeout(LIMIT, client.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes, b"pong");

    tx.send(true).unwrap();
    join_server(task).await;
    assert_closed(&mut client).await;
    assert_closed(&mut upstream).await;
    assert_eq!(Arc::strong_count(&fixture.engine), 1);
    assert_eq!(Arc::strong_count(&fixture.ca), 1);
}

#[tokio::test]
async fn forward_shutdown_cancels_active_plain_http_and_joins_workers() {
    let fixture = Fixture::new();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (tx, rx) = watch::channel(false);
    let (addr, task) = fixture.forward(rx).await;
    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://{}/stream HTTP/1.1\r\nHost: {}\r\n\r\n",
                origin.local_addr().unwrap(),
                origin.local_addr().unwrap()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (mut upstream, _) = timeout(LIMIT, origin.accept()).await.unwrap().unwrap();
    read_until(&mut upstream, b"\r\n\r\n").await;
    upstream
        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nlive\r\n")
        .await
        .unwrap();
    read_until(&mut client, b"live").await;

    tx.send(true).unwrap();
    join_server(task).await;
    // The stream has a final CRLF buffered before the shutdown, so drain it first.
    read_until(&mut client, b"\r\n").await;
    assert_closed(&mut client).await;
    assert_closed(&mut upstream).await;
    assert_eq!(
        Arc::strong_count(&fixture.engine),
        1,
        "accepted workers must be joined before serve returns"
    );
    assert_eq!(Arc::strong_count(&fixture.ca), 1);
}
