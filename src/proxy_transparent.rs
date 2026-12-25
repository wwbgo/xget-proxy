use crate::ca::{self, CertAuthority, CA_CRL_PATH};
use crate::config::TransparentConfig;
use crate::history::{is_peer_closed_error, tls_handshake_error_for_stage};
use crate::proxy_http::{crl_http_response, extract_request_host, ScopedExecutor};
use crate::upstream::{text_response, UpstreamEngine};
use anyhow::{anyhow, Context, Result};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, info, warn};

pub struct TransparentListeners {
    pub https_listener: TcpListener,
    pub https_addr: SocketAddr,
    pub http_listener: Option<TcpListener>,
    pub http_addr: Option<SocketAddr>,
}

pub(crate) async fn bind_mode_b(endpoint: SocketAddr) -> std::io::Result<TcpListener> {
    #[cfg(target_os = "macos")]
    if endpoint.ip().is_loopback() && (1..1024).contains(&endpoint.port()) {
        return bind_macos_loopback_interface(endpoint);
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::{Error, ErrorKind};
        match TcpListener::bind(endpoint).await {
            Err(error) if error.kind() == ErrorKind::PermissionDenied && endpoint.ip().is_loopback()
                && (1..1024).contains(&endpoint.port()) => {
                let listener = tokio::task::spawn_blocking(move || crate::linux::listener::bind(endpoint))
                    .await.map_err(Error::other)?
                    .map_err(|error| Error::new(ErrorKind::PermissionDenied, format!("{error:#}")))?;
                TcpListener::from_std(listener)
            }
            result => result,
        }
    }
    #[cfg(not(target_os = "linux"))]
    TcpListener::bind(endpoint).await
}

#[cfg(target_os = "macos")]
fn bind_macos_loopback_interface(endpoint: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::num::NonZeroU32;

    // Ensure the requested address is configured before using an interface-scoped socket.
    let _probe = std::net::TcpListener::bind(SocketAddr::new(endpoint.ip(), 0))?;
    let lo0 = NonZeroU32::new(unsafe { libc::if_nametoindex(c"lo0".as_ptr()) })
        .ok_or_else(std::io::Error::last_os_error)?;
    let socket = Socket::new(Domain::for_address(endpoint), Type::STREAM, Some(Protocol::TCP))?;
    // Scope to lo0 before binding; an unrestricted wildcard listener is not a fallback.
    let wildcard = if endpoint.is_ipv4() {
        socket.bind_device_by_index_v4(Some(lo0))?;
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        socket.set_only_v6(true)?;
        socket.bind_device_by_index_v6(Some(lo0))?;
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::new(wildcard, endpoint.port()).into())?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

fn accept_mode_b(stream: &tokio::net::TcpStream, peer: SocketAddr, expected: SocketAddr) -> bool {
    peer.ip().is_loopback() && stream.local_addr().is_ok_and(|local| local == expected)
}

/// Bind Mode B transparent listeners (`bind_ip:443` and optionally `bind_ip:80`).
pub async fn bind_transparent_proxy(cfg: &TransparentConfig) -> Result<TransparentListeners> {
    let ip: std::net::IpAddr = cfg.bind_ip.parse().context("invalid Mode B loopback IP")?;
    anyhow::ensure!(ip.is_loopback(), "Mode B must listen on loopback");
    let https_bind = SocketAddr::new(ip, cfg.https_port);
    let https_listener = bind_mode_b(https_bind).await.with_context(|| {
        format!(
            "failed to bind Mode B HTTPS transparent listener on {} (Administrator privileges or port conflict?)",
            https_bind
        )
    })?;
    let https_addr = SocketAddr::new(ip, https_listener.local_addr()?.port());

    let (http_listener, http_addr) = if cfg.http_port > 0 {
        let http_bind = SocketAddr::new(ip, cfg.http_port);
        match bind_mode_b(http_bind).await {
            Ok(l) => {
                let a = SocketAddr::new(ip, l.local_addr()?.port());
                (Some(l), Some(a))
            }
            Err(e) if cfg!(target_os = "macos")
                || (cfg!(target_os = "linux") && e.kind() == std::io::ErrorKind::PermissionDenied) => {
                return Err(e).context(format!("failed to bind Mode B HTTP on {http_bind}; choose an available loopback port or disable plain HTTP"));
            }
            Err(e) => {
                warn!(
                    addr = %http_bind,
                    error = %e,
                    "failed to bind optional Mode B HTTP port; continuing with HTTPS only"
                );
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    Ok(TransparentListeners {
        https_listener,
        https_addr,
        http_listener,
        http_addr,
    })
}

pub async fn serve_transparent_proxy(
    listeners: TransparentListeners,
    engine: Arc<UpstreamEngine>,
    ca: Arc<CertAuthority>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    serve_transparent_proxy_with_crl(listeners, engine, ca, Vec::new(), shutdown).await
}

pub async fn serve_transparent_proxy_with_crl(
    listeners: TransparentListeners,
    engine: Arc<UpstreamEngine>,
    ca: Arc<CertAuthority>,
    crl_urls: Vec<String>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let http_server = listeners.http_listener.zip(listeners.http_addr);
    let mut crl_urls = ca::normalize_crl_urls(&crl_urls);
    if let Some((_, http_addr)) = http_server.as_ref() {
        let url = ca::crl_url_for_addr(*http_addr);
        if !crl_urls.iter().any(|existing| existing == &url) {
            crl_urls.push(url);
        }
    }

    // If neither Mode A nor Mode B's HTTP port is serving /ca.crl, bind an ephemeral loopback
    // HTTP listener solely for CRL distribution so Schannel revocation checks still succeed.
    let fallback_crl = if crl_urls.is_empty() {
        match bind_fallback_crl_listener(listeners.https_addr.ip()).await {
            Ok((listener, addr)) => {
                crl_urls.push(ca::crl_url_for_addr(addr));
                info!(addr = %addr, "Mode B ephemeral CRL responder listening");
                Some((listener, addr))
            }
            Err(e) => {
                warn!(error = %e, "failed to bind fallback loopback CRL listener; continuing without CDP");
                None
            }
        }
    } else {
        None
    };

    let tls_cfg = ca.build_sni_server_config_with_crl(crl_urls)?;

    info!(addr = %listeners.https_addr, "Mode B (Hosts + SNI HTTPS transparent proxy) listening");

    let https_task = serve_https_loop(
        listeners.https_listener,
        listeners.https_addr,
        tls_cfg,
        engine.clone(),
        shutdown.clone(),
    );

    if let Some((http_listener, addr)) = http_server {
        info!(addr = %addr, "Mode B (Hosts HTTP transparent proxy) listening");
        let http_task = serve_http_loop(http_listener, addr, engine, ca, shutdown);
        tokio::try_join!(https_task, http_task)?;
    } else if let Some((crl_listener, addr)) = fallback_crl {
        let crl_task = serve_crl_only_loop(crl_listener, addr, ca, shutdown);
        tokio::try_join!(https_task, crl_task)?;
    } else {
        https_task.await?;
    }

    Ok(())
}

async fn bind_fallback_crl_listener(preferred_ip: IpAddr) -> std::io::Result<(TcpListener, SocketAddr)> {
    let preferred_ip = if preferred_ip.is_loopback() {
        preferred_ip
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    let preferred = SocketAddr::new(preferred_ip, 0);
    match TcpListener::bind(preferred).await {
        Ok(listener) => {
            let addr = listener.local_addr()?;
            Ok((listener, addr))
        }
        Err(_) if preferred_ip != IpAddr::V4(Ipv4Addr::LOCALHOST) => {
            let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
            let addr = listener.local_addr()?;
            Ok((listener, addr))
        }
        Err(e) => Err(e),
    }
}

fn is_local_crl_request(req: &Request<Incoming>, local_addr: SocketAddr) -> bool {
    if req.uri().path() != CA_CRL_PATH {
        return false;
    }
    match extract_request_host(req) {
        None => true,
        Some(host) => {
            let trimmed = host.trim_start_matches('[').trim_end_matches(']');
            trimmed.eq_ignore_ascii_case("localhost")
                || trimmed
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip == local_addr.ip() || ip.is_loopback())
        }
    }
}

async fn serve_https_loop(
    listener: TcpListener,
    local_addr: SocketAddr,
    tls_cfg: Arc<rustls::ServerConfig>,
    engine: Arc<UpstreamEngine>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut connections = JoinSet::new();
    let executor = ScopedExecutor::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    info!("Mode B HTTPS transparent proxy shutting down");
                    break;
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            res = listener.accept() => {
                let (stream, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "Mode B HTTPS accept failed");
                        continue;
                    }
                };
                if !accept_mode_b(&stream, peer, local_addr) { continue; }
                let _ = stream.set_nodelay(true);
                let tls_cfg = tls_cfg.clone();
                let engine = engine.clone();
                let executor = executor.clone();
                connections.spawn(async move {
                    let started = Instant::now();
                    let handshake_deadline =
                        tokio::time::Instant::now() + engine.connect_timeout();
                    let mut sni = None;
                    let mut after_client_hello = false;
                    let mut peek_buf = [0u8; 1];
                    match tokio::time::timeout_at(handshake_deadline, stream.peek(&mut peek_buf)).await {
                        Ok(Ok(0)) => {
                            debug!(peer = %peer, "Mode B idle TLS connection closed before ClientHello");
                            return;
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) if is_peer_closed_error(&e) => {
                            debug!(peer = %peer, error = %e, "Mode B idle TLS connection reset before ClientHello");
                            return;
                        }
                        Ok(Err(e)) => {
                            debug!(peer = %peer, error = %e, "Mode B TLS peek failed");
                            engine.history.record_connection(
                                "TLS",
                                &local_addr.to_string(),
                                "tls",
                                started,
                                Some(tls_handshake_error_for_stage(&e, false)),
                            );
                            return;
                        }
                        Err(_) => {
                            debug!(peer = %peer, "Mode B TLS handshake timed out");
                            engine.history.record_connection(
                                "TLS",
                                &local_addr.to_string(),
                                "tls",
                                started,
                                Some("TLS 握手超时"),
                            );
                            return;
                        }
                    }
                    let tls_stream = match tokio::time::timeout_at(handshake_deadline, async {
                        let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await?;
                        sni = hello.client_hello().server_name().map(str::to_owned);
                        after_client_hello = true;
                        hello.into_stream(tls_cfg).await
                    }).await {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            debug!(peer = %peer, error = %e, after_client_hello, "Mode B TLS handshake failed");
                            let host = sni.unwrap_or_else(|| local_addr.to_string());
                            engine.history.record_connection(
                                "TLS",
                                &host,
                                "tls",
                                started,
                                Some(tls_handshake_error_for_stage(&e, after_client_hello)),
                            );
                            return;
                        }
                        Err(_) => {
                            debug!(peer = %peer, "Mode B TLS handshake timed out");
                            let host = sni.unwrap_or_else(|| local_addr.to_string());
                            engine.history.record_connection(
                                "TLS", &host, "tls", started, Some("TLS 握手超时"),
                            );
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let engine = engine.clone();
                        let sni = sni.clone();
                        async move {
                            let host = extract_request_host(&req).or(sni);
                            let resp = match host {
                                Some(h) => engine.handle_intercepted(req, &h, "https").await,
                                None => text_response(StatusCode::BAD_REQUEST, "missing SNI / Host header"),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    if let Err(e) = auto::Builder::new(executor)
                        .serve_connection(io, svc)
                        .await
                    {
                        debug!(peer = %peer, error = %anyhow!("{}", e), "Mode B HTTPS connection ended");
                    }
                });
            }
        }
    }
    drop(listener);
    connections.shutdown().await;
    executor.shutdown().await;
    debug!("Mode B accepted connections stopped");
    Ok(())
}

async fn serve_http_loop(
    listener: TcpListener,
    local_addr: SocketAddr,
    engine: Arc<UpstreamEngine>,
    ca: Arc<CertAuthority>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut connections = JoinSet::new();
    let executor = ScopedExecutor::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    info!("Mode B HTTP transparent proxy shutting down");
                    break;
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            res = listener.accept() => {
                let (stream, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "Mode B HTTP accept failed");
                        continue;
                    }
                };
                if !accept_mode_b(&stream, peer, local_addr) { continue; }
                let _ = stream.set_nodelay(true);
                let engine = engine.clone();
                let ca = ca.clone();
                let executor = executor.clone();
                connections.spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let engine = engine.clone();
                        let ca = ca.clone();
                        async move {
                            if is_local_crl_request(&req, local_addr) {
                                return Ok::<_, std::convert::Infallible>(crl_http_response(&ca, req.method()));
                            }
                            let resp = match extract_request_host(&req) {
                                Some(h) => engine.handle_intercepted(req, &h, "http").await,
                                None => text_response(StatusCode::BAD_REQUEST, "missing Host header"),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    if let Err(e) = auto::Builder::new(executor)
                        .serve_connection(io, svc)
                        .await
                    {
                        debug!(peer = %peer, error = %anyhow!("{}", e), "Mode B HTTP connection ended");
                    }
                });
            }
        }
    }
    drop(listener);
    connections.shutdown().await;
    executor.shutdown().await;
    debug!("Mode B accepted connections stopped");
    Ok(())
}

async fn serve_crl_only_loop(
    listener: TcpListener,
    local_addr: SocketAddr,
    ca: Arc<CertAuthority>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut connections = JoinSet::new();
    let executor = ScopedExecutor::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    info!("Mode B fallback CRL listener shutting down");
                    break;
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            res = listener.accept() => {
                let (stream, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "Mode B fallback CRL accept failed");
                        continue;
                    }
                };
                if !accept_mode_b(&stream, peer, local_addr) { continue; }
                let _ = stream.set_nodelay(true);
                let ca = ca.clone();
                let executor = executor.clone();
                connections.spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let ca = ca.clone();
                        async move {
                            let resp = if req.uri().path() == CA_CRL_PATH {
                                crl_http_response(&ca, req.method())
                            } else {
                                text_response(StatusCode::NOT_FOUND, "not found")
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    if let Err(e) = auto::Builder::new(executor)
                        .serve_connection(io, svc)
                        .await
                    {
                        debug!(peer = %peer, error = %anyhow!("{}", e), "Mode B fallback CRL connection ended");
                    }
                });
            }
        }
    }
    drop(listener);
    connections.shutdown().await;
    executor.shutdown().await;
    debug!("Mode B fallback CRL connections stopped");
    Ok(())
}
