use crate::ca::CertAuthority;
use crate::config::TransparentConfig;
use crate::history::tls_handshake_error;
use crate::proxy_http::{extract_request_host, ScopedExecutor};
use crate::upstream::{text_response, UpstreamEngine};
use anyhow::{anyhow, Context, Result};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto;
use std::net::SocketAddr;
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
    let tls_cfg = ca.build_sni_server_config()?;

    info!(addr = %listeners.https_addr, "Mode B (Hosts + SNI HTTPS transparent proxy) listening");

    let https_task = serve_https_loop(
        listeners.https_listener,
        listeners.https_addr,
        tls_cfg,
        engine.clone(),
        shutdown.clone(),
    );

    if let Some(http_listener) = listeners.http_listener {
        if let Some(addr) = listeners.http_addr {
            info!(addr = %addr, "Mode B (Hosts HTTP transparent proxy) listening");
            let http_task = serve_http_loop(http_listener, addr, engine, shutdown);
            tokio::try_join!(https_task, http_task)?;
        } else {
            https_task.await?;
        }
    } else {
        https_task.await?;
    }

    Ok(())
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
                let tls_cfg = tls_cfg.clone();
                let engine = engine.clone();
                let executor = executor.clone();
                connections.spawn(async move {
                    let started = Instant::now();
                    let mut sni = None;
                    let handshake = async {
                        let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await?;
                        sni = hello.client_hello().server_name().map(str::to_owned);
                        hello.into_stream(tls_cfg).await
                    };
                    let tls_stream = match handshake.await {
                        Ok(s) => s,
                        Err(e) => {
                            debug!(peer = %peer, error = %e, "Mode B TLS handshake failed");
                            let host = sni.unwrap_or_else(|| local_addr.to_string());
                            engine.history.record_connection(
                                "TLS", &host, "tls", started, Some(tls_handshake_error(&e)),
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
                let engine = engine.clone();
                let executor = executor.clone();
                connections.spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let engine = engine.clone();
                        async move {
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
