use crate::config::Config;
use crate::controller::ProxyController;
use crate::sysproxy;
use crate::upstream::{full_body, BoxBody};
use anyhow::{Context, Result};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rand::Rng;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, warn};

const UI_HTML_TEMPLATE: &str = include_str!("ui.html");
const MAX_UI_BODY_BYTES: usize = 64 * 1024;

pub struct UiServerHandle {
    pub addr: SocketAddr,
    pub token: String,
}

impl UiServerHandle {
    /// Restrict document navigation to the two entry documents, not an origin prefix.
    pub fn allows_navigation(&self, url: &str) -> bool {
        url == format!("http://{}/", self.addr) || url == format!("http://{}/index.html", self.addr)
    }

    /// Deliver the bearer through native WebView initialization only. Wry on
    /// Windows also runs initialization scripts in subframes, so the JS guard
    /// is mandatory even when the builder requests main-frame-only execution.
    pub fn initialization_script(&self) -> String {
        let root = serde_json::to_string(&format!("http://{}/", self.addr)).unwrap();
        let index = serde_json::to_string(&format!("http://{}/index.html", self.addr)).unwrap();
        let token = serde_json::to_string(&self.token).unwrap();
        format!(
            r#"(() => {{
  'use strict';
  if (window.top !== window.self ||
      (window.location.href !== {root} && window.location.href !== {index})) return;
  const origin = window.location.origin;
  const nativeFetch = window.fetch.bind(window);
  const token = {token};
  Object.defineProperty(window, '__xgetApiFetch', {{
    configurable: false, writable: false,
    value: (path, options = {{}}) => {{
      const url = new URL(path, origin);
      if (typeof path !== 'string' || !path.startsWith('/api/') ||
          url.origin !== origin || !url.pathname.startsWith('/api/') ||
          url.username || url.password) throw new Error('Invalid desktop API target');
      const headers = new Headers(options.headers);
      headers.set('X-Xget-Token', token);
      return nativeFetch(url.href, {{ ...options, headers, redirect: 'error', credentials: 'omit' }});
    }}
  }});
}})();"#
        )
    }
}

struct UiState {
    controller: Arc<ProxyController>,
    token: String,
    html: String,
    authority: String,
    origin: String,
}

#[derive(Deserialize)]
struct UpdateConfigReq {
    config: Config,
    #[serde(default = "default_true")]
    restart: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaReq {
    #[serde(default)]
    machine: bool,
}

#[derive(Deserialize)]
struct SysProxyReq {
    enabled: bool,
}

#[derive(Deserialize)]
struct RewriteReq {
    url: String,
}

#[derive(Deserialize)]
struct CopyReq {
    text: String,
}

#[derive(Deserialize)]
struct OpenPathReq {
    target: String,
}

fn generate_token() -> String {
    let mut rng = rand::thread_rng();
    let bytes: [u8; 16] = rng.gen();
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

pub async fn start_ui_server(
    controller: Arc<ProxyController>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<UiServerHandle> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed to bind local GUI API server on 127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let token = generate_token();
    let html = UI_HTML_TEMPLATE.to_owned();

    let state = Arc::new(UiState {
        controller,
        token: token.clone(),
        html,
        authority: addr.to_string(),
        origin: format!("http://{}", addr),
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let (stream, _peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            warn!(error = %e, "UI server accept error");
                            continue;
                        }
                    };
                    let state = state.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let state = state.clone();
                            async move {
                                Ok::<_, std::convert::Infallible>(handle_ui_request(req, state).await)
                            }
                        });
                        if let Err(e) = http1::Builder::new().serve_connection(io, svc).await {
                            debug!(error = %e, "UI connection closed");
                        }
                    });
                }
            }
        }
    });

    Ok(UiServerHandle { addr, token })
}

async fn handle_ui_request(req: Request<Incoming>, state: Arc<UiState>) -> Response<BoxBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    // A loopback bind alone is not an authority boundary. Reject aliases and
    // absolute-form requests whose authority disagrees with this listener.
    let mut hosts = req.headers().get_all("host").iter();
    if hosts.next().and_then(|v| v.to_str().ok()) != Some(state.authority.as_str())
        || hosts.next().is_some()
        || req
            .uri()
            .authority()
            .is_some_and(|a| a.as_str() != state.authority)
        || req.uri().scheme_str().is_some_and(|s| s != "http")
    {
        return json_error(StatusCode::FORBIDDEN, "invalid UI authority");
    }
    let mut origins = req.headers().get_all("origin").iter();
    if let Some(origin) = origins.next() {
        if origin.to_str().ok() != Some(state.origin.as_str()) || origins.next().is_some() {
            return json_error(StatusCode::FORBIDDEN, "invalid UI origin");
        }
    }

    if method == Method::GET && (path == "/" || path == "/index.html") {
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .header("cache-control", "no-store")
            .header("x-frame-options", "DENY")
            .header("x-content-type-options", "nosniff")
            .header("referrer-policy", "no-referrer")
            .header("content-security-policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            .body(full_body(state.html.clone()))
            .unwrap();
    }

    // Authenticate the complete API namespace before method or route dispatch.
    if path == "/api" || path.starts_with("/api/") {
        let mut tokens = req.headers().get_all("x-xget-token").iter();
        let provided = tokens.next().and_then(|v| v.to_str().ok());
        if provided != Some(state.token.as_str()) || tokens.next().is_some() {
            return json_error(StatusCode::FORBIDDEN, "invalid session token");
        }
    }

    if method == Method::GET && path == "/api/state" {
        let ctrl = state.controller.clone();
        return match tokio::task::spawn_blocking(move || ctrl.snapshot()).await {
            Ok(snap) => json_response(StatusCode::OK, &snap),
            Err(e) => json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("snapshot task join error: {}", e),
            ),
        };
    }

    if method == Method::POST && path.starts_with("/api/") {
        if req
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|len| len > MAX_UI_BODY_BYTES as u64)
        {
            return json_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
        let body_bytes = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            Limited::new(req.into_body(), MAX_UI_BODY_BYTES).collect(),
        )
        .await
        {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
                return json_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            }
            Ok(Err(_)) => return json_error(StatusCode::BAD_REQUEST, "read body failed"),
            Err(_) => return json_error(StatusCode::REQUEST_TIMEOUT, "request body timeout"),
        };

        return match path.as_str() {
            "/api/proxy/start" => match state.controller.start().await {
                Ok(()) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({ "ok": true, "state": state.controller.snapshot() }),
                ),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{:#}", e)),
            },
            "/api/proxy/stop" => match state.controller.stop().await {
                Ok(()) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({ "ok": true, "state": state.controller.snapshot() }),
                ),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{:#}", e)),
            },
            "/api/proxy/restart" => match state.controller.restart().await {
                Ok(()) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({ "ok": true, "state": state.controller.snapshot() }),
                ),
                Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{:#}", e)),
            },
            "/api/history/clear" => {
                state.controller.clear_history();
                json_response(
                    StatusCode::OK,
                    &serde_json::json!({ "ok": true, "state": state.controller.snapshot() }),
                )
            }
            "/api/config" => {
                let parsed: UpdateConfigReq = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        return json_error(StatusCode::BAD_REQUEST, format!("配置格式错误: {}", e))
                    }
                };
                match state
                    .controller
                    .update_config(parsed.config, true, parsed.restart)
                    .await
                {
                    Ok(()) => json_response(
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "state": state.controller.snapshot() }),
                    ),
                    Err(e) => json_error(StatusCode::BAD_REQUEST, format!("{:#}", e)),
                }
            }
            "/api/ca/install" => {
                let parsed: CaReq = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(_) => return json_error(StatusCode::BAD_REQUEST, "invalid CA request"),
                };
                if parsed.machine {
                    return json_error(
                        StatusCode::FORBIDDEN,
                        "GUI CA actions support CurrentUser only",
                    );
                }
                let ctrl = state.controller.clone();
                match tokio::task::spawn_blocking(move || ctrl.install_ca(false)).await {
                    Ok(Ok(msg)) => json_response(
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "message": msg, "state": state.controller.snapshot() }),
                    ),
                    Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{:#}", e)),
                    Err(e) => json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("task join error: {}", e),
                    ),
                }
            }
            "/api/ca/uninstall" => {
                let parsed: CaReq = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(_) => return json_error(StatusCode::BAD_REQUEST, "invalid CA request"),
                };
                if parsed.machine {
                    return json_error(
                        StatusCode::FORBIDDEN,
                        "GUI CA actions support CurrentUser only",
                    );
                }
                let ctrl = state.controller.clone();
                match tokio::task::spawn_blocking(move || ctrl.uninstall_ca(false)).await {
                    Ok(Ok(msg)) => json_response(
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "message": msg, "state": state.controller.snapshot() }),
                    ),
                    Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{:#}", e)),
                    Err(e) => json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("task join error: {}", e),
                    ),
                }
            }
            "/api/sysproxy" => {
                let parsed: SysProxyReq = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        return json_error(StatusCode::BAD_REQUEST, format!("bad request: {}", e))
                    }
                };
                let ctrl = state.controller.clone();
                match tokio::task::spawn_blocking(move || ctrl.set_sysproxy_pac(parsed.enabled)).await {
                    Ok(Ok(())) => json_response(
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "state": state.controller.snapshot() }),
                    ),
                    Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
                    Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("task join error: {e}")),
                }
            }
            "/api/rewrite" => {
                let parsed: RewriteReq = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        return json_error(StatusCode::BAD_REQUEST, format!("bad request: {}", e))
                    }
                };
                let preview = state.controller.rewrite_preview(&parsed.url);
                json_response(StatusCode::OK, &preview)
            }
            "/api/copy" => {
                let parsed: CopyReq = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        return json_error(StatusCode::BAD_REQUEST, format!("bad request: {}", e))
                    }
                };
                match tokio::task::spawn_blocking(move || sysproxy::copy_to_clipboard(&parsed.text))
                    .await
                {
                    Ok(Ok(())) => json_response(StatusCode::OK, &serde_json::json!({ "ok": true })),
                    Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{:#}", e)),
                    Err(e) => json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("task join error: {}", e),
                    ),
                }
            }
            "/api/open-path" => {
                let parsed: OpenPathReq = match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        return json_error(StatusCode::BAD_REQUEST, format!("bad request: {}", e))
                    }
                };
                let ctrl = state.controller.clone();
                let res = tokio::task::spawn_blocking(move || match parsed.target.as_str() {
                    "config" => ctrl
                        .ensure_config_file_exists()
                        .and_then(|p| sysproxy::open_in_shell(&p)),
                    "data_dir" => {
                        let dir = Config::default_data_dir();
                        let _ = std::fs::create_dir_all(&dir);
                        sysproxy::open_in_shell(&dir)
                    }
                    _ => Err(anyhow::anyhow!("unknown target")),
                })
                .await;
                match res {
                    Ok(Ok(())) => json_response(StatusCode::OK, &serde_json::json!({ "ok": true })),
                    Ok(Err(e)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{:#}", e)),
                    Err(e) => json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("task join error: {}", e),
                    ),
                }
            }
            _ => json_error(StatusCode::NOT_FOUND, "not found"),
        };
    }

    json_error(StatusCode::NOT_FOUND, "not found")
}

fn json_response<T: serde::Serialize>(status: StatusCode, val: &T) -> Response<BoxBody> {
    let body = serde_json::to_string(val).unwrap_or_else(|_| "{}".into());
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .header("x-frame-options", "DENY")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header(
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        )
        .body(full_body(body))
        .unwrap()
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response<BoxBody> {
    json_response(
        status,
        &serde_json::json!({ "ok": false, "error": msg.into() }),
    )
}
