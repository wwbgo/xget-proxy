use crate::ca::{self, CertAuthority, CA_CRL_PATH};
use crate::config::ForwardProxyConfig;
use crate::history::{is_peer_closed_error, tls_handshake_error_for_stage};
use crate::router::Router;
use crate::upstream::{full_body, text_response, BoxBody, UpstreamEngine};
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, info, warn};
use url::Url;

// Hyper HTTP/2 dispatches request futures through its executor. Track those
// children too: aborting the socket task alone need not finish their drops.
pub(crate) struct ScopedExecutor {
    tasks: Arc<Mutex<Option<JoinSet<()>>>>,
    owner: bool,
}

impl Clone for ScopedExecutor {
    fn clone(&self) -> Self {
        Self {
            tasks: self.tasks.clone(),
            owner: false,
        }
    }
}

impl Drop for ScopedExecutor {
    fn drop(&mut self) {
        if self.owner {
            // Also cancel children if the server future itself is dropped.
            self.tasks.lock().unwrap().take();
        }
    }
}

impl ScopedExecutor {
    pub(crate) fn new() -> Self {
        Self {
            tasks: Arc::new(Mutex::new(Some(JoinSet::new()))),
            owner: true,
        }
    }

    pub(crate) async fn shutdown(&self) {
        let tasks = self.tasks.lock().unwrap().take();
        if let Some(mut tasks) = tasks {
            tasks.shutdown().await;
        }
    }
}

impl<F> hyper::rt::Executor<F> for ScopedExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send,
{
    fn execute(&self, future: F) {
        if let Some(tasks) = self.tasks.lock().unwrap().as_mut() {
            while tasks.try_join_next().is_some() {}
            tasks.spawn(async move {
                let _ = future.await;
            });
        }
    }
}

pub struct HttpProxyState {
    pub cfg: ForwardProxyConfig,
    pub engine: Arc<UpstreamEngine>,
    pub ca: Arc<CertAuthority>,
    pub bound_addr: SocketAddr,
}

/// Bind Mode A listener and return the bound socket address along with the running server future.
pub async fn bind_forward_proxy(
    cfg: ForwardProxyConfig,
    engine: Arc<UpstreamEngine>,
    ca: Arc<CertAuthority>,
) -> Result<(TcpListener, Arc<HttpProxyState>)> {
    let listener = TcpListener::bind(&cfg.listen_addr)
        .await
        .with_context(|| format!("failed to bind Mode A forward proxy on {}", cfg.listen_addr))?;
    let bound_addr = listener.local_addr()?;
    let state = Arc::new(HttpProxyState {
        cfg,
        engine,
        ca,
        bound_addr,
    });
    Ok((listener, state))
}

pub async fn serve_forward_proxy(
    listener: TcpListener,
    state: Arc<HttpProxyState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    info!(addr = %state.bound_addr, "Mode A (selective MITM forward proxy) listening");
    let mut connections = JoinSet::new();
    let executor = ScopedExecutor::new();
    let (tunnels_tx, mut tunnels_rx) = mpsc::unbounded_channel();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    info!("Mode A forward proxy shutting down");
                    break;
                }
            }
            Some(tunnel) = tunnels_rx.recv() => {
                connections.spawn(serve_connect_tunnel(tunnel, executor.clone()));
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            res = listener.accept() => {
                let (stream, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "Mode A accept failed");
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let state = state.clone();
                let tunnels_tx = tunnels_tx.clone();
                connections.spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let state = state.clone();
                        let tunnels_tx = tunnels_tx.clone();
                        async move { Ok::<_, std::convert::Infallible>(handle_proxy_request(req, state, tunnels_tx).await) }
                    });
                    if let Err(e) = http1::Builder::new()
                        .preserve_header_case(true)
                        .title_case_headers(true)
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await
                    {
                        debug!(peer = %peer, error = %e, "Mode A client connection ended");
                    }
                });
            }
        }
    }
    drop(listener);
    // Dropping the queue also drops upgrades not yet started. Every running
    // HTTP connection and CONNECT tunnel belongs to this same JoinSet.
    drop(tunnels_rx);
    drop(tunnels_tx);
    connections.shutdown().await;
    executor.shutdown().await;
    info!("Mode A forward proxy connections stopped");
    Ok(())
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    state: Arc<HttpProxyState>,
    tunnels: mpsc::UnboundedSender<ConnectTunnel>,
) -> Response<BoxBody> {
    if req.method() == Method::CONNECT {
        return handle_connect(req, state, tunnels);
    }

    // Direct local endpoints (e.g. GET /ca.crl or proxy-form GET http://127.0.0.1:17890/ca.crl)
    if is_local_endpoint_request(&req, state.bound_addr) {
        return handle_local_endpoint(&req, &state);
    }

    // Plain HTTP proxy request: e.g. GET http://github.com/owner/repo HTTP/1.1
    let host = req.uri().host().map(|h| h.to_string()).or_else(|| {
        req.headers()
            .get(hyper::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(Router::normalize_host)
    });

    let Some(host) = host else {
        return text_response(StatusCode::BAD_REQUEST, "missing target host");
    };

    if state.engine.router.matches_host(&host) {
        return state.engine.handle_intercepted(req, &host, "http").await;
    }

    // Non-Xget plain HTTP request: forward directly (or via passthrough proxy)
    state
        .engine
        .stats
        .requests_total
        .fetch_add(1, Ordering::Relaxed);
    state
        .engine
        .stats
        .requests_passthrough
        .fetch_add(1, Ordering::Relaxed);

    let full_url = req.uri().to_string();
    let started = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let response = state.engine.forward_direct(req, &full_url).await;
    state.engine.history.record_http(
        &method, &host, &path, response.status(), "direct", started,
    );
    response
}

fn is_local_endpoint_request(req: &Request<Incoming>, bound_addr: SocketAddr) -> bool {
    is_local_endpoint_uri(req.uri(), bound_addr)
}

fn is_local_endpoint_uri(uri: &hyper::Uri, bound_addr: SocketAddr) -> bool {
    if uri.scheme().is_none() {
        return true;
    }
    if !uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("http"))
    {
        return false;
    }
    let port = uri.port_u16().unwrap_or(80);
    if port != bound_addr.port() {
        return false;
    }
    let Some(host) = uri.host() else {
        return false;
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if host.eq_ignore_ascii_case("localhost") {
        return matches!(
            bound_addr.ip(),
            IpAddr::V4(v4) if v4.is_unspecified() || v4 == Ipv4Addr::LOCALHOST
        ) || matches!(
            bound_addr.ip(),
            IpAddr::V6(v6) if v6.is_unspecified() || v6 == Ipv6Addr::LOCALHOST
        );
    }
    host.parse::<IpAddr>().is_ok_and(|ip| {
        ip == bound_addr.ip()
            || (bound_addr.ip().is_unspecified()
                && ip.is_loopback()
                && ip.is_ipv4() == bound_addr.ip().is_ipv4())
    })
}

pub(crate) fn crl_http_response(ca: &CertAuthority, method: &Method) -> Response<BoxBody> {
    if *method != Method::GET && *method != Method::HEAD {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("allow", "GET, HEAD")
            .header("content-type", "text/plain; charset=utf-8")
            .body(full_body("method not allowed"))
            .unwrap();
    }
    match ca.crl_der() {
        Ok(der) => {
            let len = der.len();
            let body = if *method == Method::HEAD {
                Bytes::new()
            } else {
                der
            };
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/pkix-crl")
                .header("cache-control", "no-cache")
                .header("content-length", len.to_string())
                .body(full_body(body))
                .unwrap()
        }
        Err(e) => {
            warn!(error = %e, "failed to generate local CA CRL");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to generate CRL: {e}"),
            )
        }
    }
}

fn handle_local_endpoint(req: &Request<Incoming>, state: &HttpProxyState) -> Response<BoxBody> {
    match req.uri().path() {
        "/_xget/status" | "/status" => {
            let payload = serde_json::json!({
                "service": "xget-proxy",
                "mode": "forward-proxy",
                "listen_addr": state.bound_addr.to_string(),
                "nodes": state.engine.node_urls(),
                "active_hosts": state.engine.router.active_hosts(),
                "ca_cert_path": state.ca.cert_path().display().to_string(),
                "stats": state.engine.stats.snapshot(),
            });
            let body = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json; charset=utf-8")
                .body(full_body(body))
                .unwrap()
        }
        "/proxy.pac" => {
            let pac = state.engine.router.generate_pac(
                &state.bound_addr.to_string(),
                state.cfg.passthrough_proxy.as_deref(),
            );
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/x-ns-proxy-autoconfig")
                .body(full_body(pac))
                .unwrap()
        }
        "/ca.crt" => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/x-x509-ca-cert")
            .header(
                "content-disposition",
                "attachment; filename=\"xget-proxy-ca.crt\"",
            )
            .body(full_body(state.ca.ca_cert_pem().to_string()))
            .unwrap(),
        CA_CRL_PATH => crl_http_response(&state.ca, req.method()),
        _ => text_response(
            StatusCode::OK,
            format!(
                "xget-proxy is running on {}.\nEndpoints: /_xget/status, /proxy.pac, /ca.crt, /ca.crl\n",
                state.bound_addr
            ),
        ),
    }
}

struct ConnectTunnel {
    upgrade: hyper::upgrade::OnUpgrade,
    host: String,
    port: u16,
    intercept: bool,
    started: Instant,
    state: Arc<HttpProxyState>,
}

fn handle_connect(
    req: Request<Incoming>,
    state: Arc<HttpProxyState>,
    tunnels: mpsc::UnboundedSender<ConnectTunnel>,
) -> Response<BoxBody> {
    let authority = match req.uri().authority() {
        Some(a) => a.as_str().to_string(),
        None => return text_response(StatusCode::BAD_REQUEST, "CONNECT missing authority"),
    };
    let (host, port) = parse_host_port(&authority, 443);
    let intercept = state.engine.router.matches_host(&host);
    if !intercept {
        state
            .engine
            .stats
            .requests_total
            .fetch_add(1, Ordering::Relaxed);
        state
            .engine
            .stats
            .requests_passthrough
            .fetch_add(1, Ordering::Relaxed);
    }
    // Transfer ownership to the server's task scope before acknowledging CONNECT.
    // No spawned child can outlive the listener's cancellation-and-join boundary.
    let tunnel = ConnectTunnel {
        upgrade: hyper::upgrade::on(req),
        host,
        port,
        intercept,
        started: Instant::now(),
        state,
    };
    if tunnels.send(tunnel).is_err() {
        return text_response(StatusCode::SERVICE_UNAVAILABLE, "proxy shutting down");
    }
    Response::builder()
        .status(StatusCode::OK)
        .body(full_body(""))
        .unwrap()
}

async fn serve_connect_tunnel(tunnel: ConnectTunnel, executor: ScopedExecutor) {
    let ConnectTunnel {
        upgrade,
        host,
        port,
        intercept,
        started,
        state,
    } = tunnel;
    let upgraded = match upgrade.await {
        Ok(upgraded) => upgraded,
        Err(e) => {
            debug!(host = %host, error = %e, "CONNECT upgrade failed");
            state.engine.history.record_connection(
                "CONNECT", &host, "tunnel", started, Some("CONNECT 建立失败"),
            );
            return;
        }
    };
    let result = if intercept {
        serve_mitm_tunnel(upgraded, host.clone(), state, executor, started).await
    } else {
        tunnel_passthrough(upgraded, &host, port, &state, started).await
    };
    if let Err(e) = result {
        debug!(host = %host, port, error = %format!("{e:#}"), "CONNECT tunnel ended");
    }
}

struct FirstByteObserverIo<T> {
    inner: T,
    saw_bytes: bool,
    shared_saw_bytes: Arc<AtomicBool>,
}

impl<T> FirstByteObserverIo<T> {
    fn new(inner: T, shared_saw_bytes: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            saw_bytes: false,
            shared_saw_bytes,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for FirstByteObserverIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.saw_bytes {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            if buf.filled().len() > before {
                self.saw_bytes = true;
                self.shared_saw_bytes.store(true, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for FirstByteObserverIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn serve_mitm_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    fallback_host: String,
    state: Arc<HttpProxyState>,
    executor: ScopedExecutor,
    started: Instant,
) -> Result<()> {
    let crl_urls = vec![ca::crl_url_for_addr(state.bound_addr)];
    let server_cfg = state
        .ca
        .build_connect_server_config_with_crl(fallback_host.clone(), crl_urls)?;
    let saw_bytes = Arc::new(AtomicBool::new(false));
    let observed_io = FirstByteObserverIo::new(TokioIo::new(upgraded), saw_bytes.clone());
    let mut after_client_hello = false;
    let tls_stream = match tokio::time::timeout(state.engine.connect_timeout(), async {
        let hello =
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), observed_io).await?;
        after_client_hello = true;
        hello.into_stream(server_cfg).await
    })
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            if !after_client_hello
                && !saw_bytes.load(Ordering::Relaxed)
                && is_peer_closed_error(&e)
            {
                debug!(host = %fallback_host, "idle CONNECT tunnel closed before ClientHello");
                return Ok(());
            }
            state.engine.history.record_connection(
                "TLS",
                &fallback_host,
                "tls",
                started,
                Some(tls_handshake_error_for_stage(&e, after_client_hello)),
            );
            return Err(anyhow::Error::new(e).context("TLS handshake failed"));
        }
        Err(_) => {
            state.engine.history.record_connection(
                "TLS",
                &fallback_host,
                "tls",
                started,
                Some("TLS 握手超时"),
            );
            return Err(anyhow!("TLS handshake timed out"));
        }
    };

    let sni_host = tls_stream
        .get_ref()
        .1
        .server_name()
        .map(|s| s.to_string())
        .unwrap_or(fallback_host);

    let engine = state.engine.clone();
    let io = TokioIo::new(tls_stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let engine = engine.clone();
        let default_host = sni_host.clone();
        async move {
            let host = extract_request_host(&req).unwrap_or(default_host);
            Ok::<_, std::convert::Infallible>(engine.handle_intercepted(req, &host, "https").await)
        }
    });

    auto::Builder::new(executor)
        .serve_connection(io, svc)
        .await
        .map_err(|e| anyhow!("inner MITM HTTP serve error: {}", e))?;
    Ok(())
}

async fn tunnel_passthrough(
    upgraded: hyper::upgrade::Upgraded,
    target_host: &str,
    target_port: u16,
    state: &HttpProxyState,
    started: Instant,
) -> Result<()> {
    let mut client = TokioIo::new(upgraded);
    let passthrough_proxy = state.cfg.passthrough_proxy.as_deref().filter(|s| !s.trim().is_empty());
    let connect_timeout = state.engine.connect_timeout();
    let upstream = match passthrough_proxy {
        Some(proxy_url) => tokio::time::timeout(
            connect_timeout,
            connect_via_http_proxy(proxy_url, target_host, target_port),
        )
        .await
        .map_err(|_| anyhow!("timed out connecting via passthrough proxy {}", proxy_url))
        .and_then(|res| res),
        None => tokio::time::timeout(connect_timeout, TcpStream::connect((target_host, target_port)))
            .await
            .map_err(|_| anyhow!("timed out connecting {}:{}", target_host, target_port))
            .and_then(|res| {
                res.with_context(|| format!("failed to connect {}:{}", target_host, target_port))
            }),
    };
    let history = &state.engine.history;
    let mut upstream = upstream.inspect_err(|_| {
        history.record_connection("CONNECT", target_host, "tunnel", started, Some("无法连接上游"));
    })?;
    let _ = upstream.set_nodelay(true);
    history.record_connection("CONNECT", target_host, "tunnel", started, None);
    if let Err(error) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        history.record_connection("CONNECT", target_host, "tunnel", started, Some("隧道传输失败"));
        return Err(error.into());
    }
    Ok(())
}

async fn connect_via_http_proxy(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let parsed = Url::parse(proxy_url)
        .with_context(|| format!("invalid passthrough_proxy URL: {}", proxy_url))?;
    let p_host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("passthrough_proxy missing host"))?;
    let p_port = parsed.port_or_known_default().unwrap_or(8080);

    let mut stream = TcpStream::connect((p_host, p_port))
        .await
        .with_context(|| {
            format!(
                "failed to connect to passthrough proxy {}:{}",
                p_host, p_port
            )
        })?;
    let _ = stream.set_nodelay(true);

    let req = format!(
        "CONNECT {0}:{1} HTTP/1.1\r\nHost: {0}:{1}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
        target_host, target_port
    );
    stream.write_all(req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 256];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(anyhow!(
                "passthrough proxy closed connection during CONNECT"
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]);
            let status_line = head.lines().next().unwrap_or("");
            if !status_line.contains(" 200") {
                return Err(anyhow!(
                    "passthrough proxy rejected CONNECT: {}",
                    status_line
                ));
            }
            break;
        }
        if buf.len() > 16 * 1024 {
            return Err(anyhow!("passthrough proxy response header too large"));
        }
    }
    Ok(stream)
}

pub fn extract_request_host(req: &Request<Incoming>) -> Option<String> {
    if let Some(h) = req.uri().host() {
        return Some(Router::normalize_host(h));
    }
    if let Some(h) = req
        .headers()
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        return Some(Router::normalize_host(h));
    }
    None
}

fn parse_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            let host = authority[1..end].to_string();
            let port = authority[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host, port);
        }
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (authority.to_string(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(raw: &str) -> hyper::Uri {
        raw.parse().unwrap()
    }

    #[test]
    fn local_endpoint_uri_respects_bound_ip_and_address_family() {
        let lo_v4: SocketAddr = "127.0.0.1:17890".parse().unwrap();
        let lo_v4_alt: SocketAddr = "127.0.0.2:17890".parse().unwrap();
        let any_v4: SocketAddr = "0.0.0.0:17890".parse().unwrap();
        let any_v6: SocketAddr = "[::]:17890".parse().unwrap();

        assert!(is_local_endpoint_uri(&uri("/ca.crl"), lo_v4));
        assert!(is_local_endpoint_uri(&uri("http://127.0.0.1:17890/ca.crl"), lo_v4));
        assert!(is_local_endpoint_uri(&uri("http://localhost:17890/ca.crl"), lo_v4));
        assert!(is_local_endpoint_uri(&uri("http://localhost.:17890/ca.crl"), lo_v4));

        // Non-default loopback listener must not hijack localhost (127.0.0.1) traffic.
        assert!(!is_local_endpoint_uri(&uri("http://localhost:17890/ca.crl"), lo_v4_alt));
        assert!(is_local_endpoint_uri(&uri("http://127.0.0.2:17890/ca.crl"), lo_v4_alt));

        // Wildcard listeners only match loopback addresses of the same address family.
        assert!(is_local_endpoint_uri(&uri("http://127.0.0.1:17890/ca.crl"), any_v4));
        assert!(!is_local_endpoint_uri(&uri("http://[::1]:17890/ca.crl"), any_v4));
        assert!(is_local_endpoint_uri(&uri("http://[::1]:17890/ca.crl"), any_v6));
        assert!(!is_local_endpoint_uri(&uri("http://127.0.0.1:17890/ca.crl"), any_v6));

        // Wrong port or non-HTTP scheme must never match local endpoints.
        assert!(!is_local_endpoint_uri(&uri("http://127.0.0.1:9999/ca.crl"), lo_v4));
        assert!(!is_local_endpoint_uri(&uri("https://127.0.0.1:17890/ca.crl"), lo_v4));
    }
}
