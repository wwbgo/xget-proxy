use crate::config::XgetConfig;
use crate::history::HistoryStore;
use crate::router::{RewriteMatch, Router};
use crate::stats::ProxyStats;
use anyhow::{anyhow, Result};
use bytes::Bytes;
use dashmap::DashMap;
use futures_util::StreamExt;
use http_body_util::{BodyExt, BodyStream, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use rand::Rng;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::Client;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, info, warn};
use url::Url;

pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

pub fn full_body(data: impl Into<Bytes>) -> BoxBody {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed()
}

pub fn text_response(status: StatusCode, body: impl Into<String>) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(full_body(body.into()))
        .unwrap()
}

struct NodeState {
    base_url: String,
    cooldown_until: Mutex<Option<Instant>>,
}

pub struct UpstreamEngine {
    client: Client,
    direct_client: Client,
    cfg: XgetConfig,
    nodes: Vec<NodeState>,
    next_node_idx: AtomicUsize,
    semaphore: Arc<Semaphore>,
    last_dispatch: Mutex<Instant>,
    pub router: Arc<Router>,
    pub stats: Arc<ProxyStats>,
    pub history: Arc<HistoryStore>,
}

impl UpstreamEngine {
    pub fn new(cfg: XgetConfig, router: Arc<Router>, stats: Arc<ProxyStats>) -> Result<Self> {
        Self::new_with_options(cfg, router, stats, Arc::new(HistoryStore::default()), None)
    }

    pub fn new_with_history(
        cfg: XgetConfig,
        router: Arc<Router>,
        stats: Arc<ProxyStats>,
        history: Arc<HistoryStore>,
    ) -> Result<Self> {
        Self::new_with_options(cfg, router, stats, history, None)
    }

    pub fn new_with_options(
        cfg: XgetConfig,
        router: Arc<Router>,
        stats: Arc<ProxyStats>,
        history: Arc<HistoryStore>,
        passthrough_proxy: Option<String>,
    ) -> Result<Self> {
        if cfg.nodes.is_empty() {
            return Err(anyhow!(
                "xget.nodes must contain at least one Xget node URL"
            ));
        }

        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(cfg.connect_timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_keepalive(Duration::from_secs(30));

        // CRITICAL: Always ignore system HTTP_PROXY / HTTPS_PROXY unless explicitly configured
        // in `xget.upstream_proxy`, so setting system proxy to xget-proxy itself never loops!
        if let Some(proxy_url) = cfg
            .upstream_proxy
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let proxy = reqwest::Proxy::all(proxy_url)?;
            builder = builder.no_proxy().proxy(proxy);
        } else {
            builder = builder.no_proxy();
        }

        let client = builder.build()?;

        let mut direct_builder = Client::builder()
            .connect_timeout(Duration::from_secs(cfg.connect_timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_keepalive(Duration::from_secs(30));

        if let Some(proxy_url) = passthrough_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let parsed_proxy = Url::parse(proxy_url)?;
            anyhow::ensure!(
                matches!(parsed_proxy.scheme(), "http" | "https"),
                "passthrough_proxy must use http:// or https:// scheme"
            );
            anyhow::ensure!(
                parsed_proxy.host_str().is_some(),
                "passthrough_proxy URL is missing a host"
            );
            let proxy = reqwest::Proxy::custom(move |target_url| {
                if target_url
                    .host_str()
                    .is_some_and(is_loopback_host_literal)
                {
                    None
                } else {
                    Some(parsed_proxy.clone())
                }
            });
            direct_builder = direct_builder.no_proxy().proxy(proxy);
        } else {
            direct_builder = direct_builder
                .no_proxy()
                .dns_resolver(Arc::new(BypassLoopbackDns::new()));
        }

        let direct_client = direct_builder.build()?;

        let nodes = cfg
            .nodes
            .iter()
            .map(|n| NodeState {
                base_url: n.trim_end_matches('/').to_string(),
                cooldown_until: Mutex::new(None),
            })
            .collect();

        let max_conc = cfg.max_concurrency.max(1);
        Ok(Self {
            client,
            direct_client,
            cfg,
            nodes,
            next_node_idx: AtomicUsize::new(0),
            semaphore: Arc::new(Semaphore::new(max_conc)),
            last_dispatch: Mutex::new(Instant::now() - Duration::from_secs(60)),
            router,
            stats,
            history,
        })
    }

    pub fn node_urls(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.base_url.clone()).collect()
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.connect_timeout_secs.max(1))
    }

    /// Forward an intercepted HTTPS/HTTP request (`host`, `scheme`) via Xget (or direct fallback
    /// if the path isn't covered by Xget, such as non-API crates.io web pages).
    pub async fn handle_intercepted(
        &self,
        req: Request<Incoming>,
        host: &str,
        scheme: &str,
    ) -> Response<BoxBody> {
        self.stats.requests_total.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let method = req.method().clone();

        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());

        let (route, response) = if has_authority_userinfo(req.uri(), req.headers()) {
            ("blocked", credential_policy_response())
        } else if let Some(matched) = self.router.rewrite(host, &path_and_query) {
            // Check the original headers before hop-by-hop filtering or reading the body.
            // Requests carrying credentials, sensitive URLs, or non-public request shapes must
            // NEVER be sent to an Xget node — transparently bypass Xget and forward directly
            // to the genuine origin instead of returning 403.
            let xget_eligible = req
                .headers()
                .keys()
                .all(|name| public_request_header(name.as_str()))
                && !sensitive_request_url(req.uri(), req.headers(), &matched.platform_key)
                && anonymous_request_shape(req.method(), req.uri().path(), req.headers());
            if xget_eligible {
                self.forward_via_xget(req, matched, scheme).await
            } else {
                self.stats
                    .requests_passthrough
                    .fetch_add(1, Ordering::Relaxed);
                let direct_url = format!("{}://{}{}", scheme, host, path_and_query);
                debug!(
                    method = %method,
                    host = %host,
                    platform = %matched.platform_key,
                    "request requires direct origin (credentials, sensitive URL, or non-public body); bypassing xget"
                );
                ("direct", self.forward_direct(req, &direct_url).await)
            }
        } else {
            // Host was intercepted (e.g. crates.io or github.com edge case) but path is not
            // rewritten by Xget — forward directly to original origin.
            self.stats
                .requests_passthrough
                .fetch_add(1, Ordering::Relaxed);
            let direct_url = format!("{}://{}{}", scheme, host, path_and_query);
            ("direct", self.forward_direct(req, &direct_url).await)
        };
        self.history.record_http(&method, host, &path_and_query, response.status(), route, started);
        response
    }

    /// Forward a plain HTTP request directly without Xget rewriting.
    pub async fn forward_direct(
        &self,
        req: Request<Incoming>,
        target_url: &str,
    ) -> Response<BoxBody> {
        let (parts, body) = req.into_parts();
        let headers = filter_direct_request_headers(&parts.headers, &self.cfg.default_user_agent);
        let req_body = incoming_to_reqwest_stream(body);

        let mut rb = self.direct_client.request(parts.method.clone(), target_url);
        rb = rb.headers(headers).body(req_body);

        match tokio::time::timeout(
            Duration::from_secs(self.cfg.request_timeout_secs),
            rb.send(),
        )
        .await
        {
            Ok(Ok(resp)) => build_downstream_response(resp, None, None),
            Ok(Err(e)) => {
                self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                warn!(url = %target_url, error = %e, "direct upstream request failed");
                text_response(StatusCode::BAD_GATEWAY, format!("upstream error: {}", e))
            }
            Err(_) => {
                self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                text_response(StatusCode::GATEWAY_TIMEOUT, "upstream request timed out")
            }
        }
    }

    async fn forward_via_xget(
        &self,
        req: Request<Incoming>,
        matched: RewriteMatch,
        orig_scheme: &str,
    ) -> (&'static str, Response<BoxBody>) {
        let (parts, incoming_body) = req.into_parts();
        let method = parts.method;
        let headers = filter_request_headers(&parts.headers, &self.cfg.default_user_agent);

        // Determine if body should be buffered for retryability (covers GET/HEAD and small
        // POSTs such as Git Smart HTTP git-upload-pack requests).
        let content_len = parts
            .headers
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok());

        let can_buffer = match content_len {
            Some(0) => true,
            Some(n) => n <= self.cfg.max_retry_body_bytes,
            None => {
                matches!(
                    method,
                    Method::GET | Method::HEAD | Method::OPTIONS | Method::DELETE
                ) || parts
                    .headers
                    .get(hyper::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|ct| ct.contains("git-upload-pack") || ct.contains("git-receive-pack"))
                    .unwrap_or(false)
            }
        };

        let buffered_body: Option<Bytes> =
            if can_buffer {
                let collect_res = tokio::time::timeout(
                    Duration::from_secs(self.cfg.request_timeout_secs.max(1)),
                    collect_bounded(incoming_body, self.cfg.max_retry_body_bytes),
                )
                .await;
                let collect_res = match collect_res {
                    Ok(res) => res,
                    Err(_) => {
                        return (
                            "xget",
                            text_response(
                                StatusCode::REQUEST_TIMEOUT,
                                "request body read timed out",
                            ),
                        );
                    }
                };
                match collect_res {
                    Ok(CollectedBody::Full(b)) => {
                        if method != Method::POST && !b.is_empty() {
                            return ("blocked", credential_policy_response());
                        }
                        Some(b)
                    }
                    Ok(CollectedBody::Overflow(prefix, rest)) => {
                        if method != Method::POST {
                            return ("blocked", credential_policy_response());
                        }
                        self.stats.requests_xget.fetch_add(1, Ordering::Relaxed);
                        // Exceeded buffer limit — stream once without retries
                        let node_idx = self.pick_node().await;
                        let node_base = self.nodes[node_idx].base_url.clone();
                        let target_url = format!("{}{}", node_base, matched.xget_path_and_query);
                        let stream = futures_util::stream::once(async move {
                            Ok::<Bytes, std::io::Error>(prefix)
                        })
                        .chain(BodyStream::new(rest).filter_map(|item| async {
                            match item {
                                Ok(frame) => {
                                    frame.into_data().ok().map(Ok::<Bytes, std::io::Error>)
                                }
                                Err(e) => {
                                    Some(Err(std::io::Error::new(std::io::ErrorKind::Other, e)))
                                }
                            }
                        }));
                        let _permit = self.acquire_slot().await;
                        let rb = self
                            .client
                            .request(method, &target_url)
                            .headers(headers)
                            .body(reqwest::Body::wrap_stream(stream));
                        return (
                            "xget",
                            match tokio::time::timeout(
                                Duration::from_secs(self.cfg.request_timeout_secs),
                                rb.send(),
                            )
                            .await
                            {
                                Ok(Ok(resp)) => {
                                    let status = resp.status();
                                    if is_retryable_status(status) {
                                        if status == StatusCode::TOO_MANY_REQUESTS {
                                            self.stats
                                                .rate_limited_429
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        let backoff = parse_retry_after(resp.headers())
                                            .unwrap_or_else(|| self.compute_backoff(0));
                                        self.mark_node_cooldown(node_idx, backoff).await;
                                    }
                                    build_downstream_response(
                                        resp,
                                        Some((&node_base, &matched, orig_scheme)),
                                        Some(&self.nodes[node_idx].base_url),
                                    )
                                }
                                Ok(Err(e)) => {
                                    self.mark_node_cooldown(node_idx, self.compute_backoff(0))
                                        .await;
                                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                                    text_response(
                                        StatusCode::BAD_GATEWAY,
                                        format!("xget error: {}", e),
                                    )
                                }
                                Err(_) => {
                                    self.mark_node_cooldown(node_idx, self.compute_backoff(0))
                                        .await;
                                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                                    text_response(
                                        StatusCode::GATEWAY_TIMEOUT,
                                        "xget request timed out",
                                    )
                                }
                            },
                        );
                    }
                    Err(e) => {
                        return (
                            "xget",
                            text_response(
                                StatusCode::BAD_REQUEST,
                                format!("failed to read request body: {}", e),
                            ),
                        );
                    }
                }
            } else {
                self.stats.requests_xget.fetch_add(1, Ordering::Relaxed);
                // Large known Content-Length — stream directly once
                let node_idx = self.pick_node().await;
                let node_base = self.nodes[node_idx].base_url.clone();
                let target_url = format!("{}{}", node_base, matched.xget_path_and_query);
                let _permit = self.acquire_slot().await;
                let rb = self
                    .client
                    .request(method, &target_url)
                    .headers(headers)
                    .body(incoming_to_reqwest_stream(incoming_body));
                return (
                    "xget",
                    match tokio::time::timeout(
                        Duration::from_secs(self.cfg.request_timeout_secs),
                        rb.send(),
                    )
                    .await
                    {
                        Ok(Ok(resp)) => {
                            let status = resp.status();
                            if is_retryable_status(status) {
                                if status == StatusCode::TOO_MANY_REQUESTS {
                                    self.stats.rate_limited_429.fetch_add(1, Ordering::Relaxed);
                                }
                                let backoff = parse_retry_after(resp.headers())
                                    .unwrap_or_else(|| self.compute_backoff(0));
                                self.mark_node_cooldown(node_idx, backoff).await;
                            }
                            build_downstream_response(
                                resp,
                                Some((&node_base, &matched, orig_scheme)),
                                Some(&node_base),
                            )
                        }
                        Ok(Err(e)) => {
                            self.mark_node_cooldown(node_idx, self.compute_backoff(0))
                                .await;
                            self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                            text_response(StatusCode::BAD_GATEWAY, format!("xget error: {}", e))
                        }
                        Err(_) => {
                            self.mark_node_cooldown(node_idx, self.compute_backoff(0))
                                .await;
                            self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                            text_response(StatusCode::GATEWAY_TIMEOUT, "xget request timed out")
                        }
                    },
                );
            };

        self.stats.requests_xget.fetch_add(1, Ordering::Relaxed);
        let body_bytes = buffered_body.unwrap_or_default();
        let max_attempts = self.cfg.max_retries + 1;
        let mut last_err_msg = String::new();

        for attempt in 0..max_attempts {
            let node_idx = self.pick_node().await;
            let node_base = self.nodes[node_idx].base_url.clone();
            let target_url = format!("{}{}", node_base, matched.xget_path_and_query);

            let permit = self.acquire_slot().await;
            debug!(
                attempt = attempt + 1,
                method = %method,
                platform = %matched.platform_key,
                target = %target_url,
                "forwarding via xget"
            );

            let mut rb = self
                .client
                .request(method.clone(), &target_url)
                .headers(headers.clone());
            if !body_bytes.is_empty() {
                rb = rb.body(body_bytes.clone());
            }

            let send_result = tokio::time::timeout(
                Duration::from_secs(self.cfg.request_timeout_secs),
                rb.send(),
            )
            .await;

            // Release concurrency slot before any backoff sleep!
            drop(permit);

            match send_result {
                Ok(Ok(resp)) => {
                    let status = resp.status();
                    if is_retryable_status(status) {
                        if status == StatusCode::TOO_MANY_REQUESTS {
                            self.stats.rate_limited_429.fetch_add(1, Ordering::Relaxed);
                        }
                        let backoff = parse_retry_after(resp.headers())
                            .unwrap_or_else(|| self.compute_backoff(attempt));
                        self.mark_node_cooldown(node_idx, backoff).await;

                        if attempt + 1 < max_attempts {
                            self.stats.retries_total.fetch_add(1, Ordering::Relaxed);
                            warn!(
                                status = %status,
                                node = %node_base,
                                wait_ms = backoff.as_millis() as u64,
                                attempt = attempt + 1,
                                max_attempts,
                                "xget node returned retryable status; backing off"
                            );
                            // If we have another healthy node available immediately, skip sleep
                            if !self.has_ready_node().await {
                                tokio::time::sleep(backoff).await;
                            }
                            continue;
                        }
                        // Out of retries — return the upstream status response as-is
                        return (
                            "xget",
                            build_downstream_response(
                                resp,
                                Some((&node_base, &matched, orig_scheme)),
                                Some(&node_base),
                            ),
                        );
                    }

                    info!(
                        method = %method,
                        platform = %matched.platform_key,
                        host = %matched.original_host,
                        status = status.as_u16(),
                        node = %node_base,
                        "xget proxied"
                    );
                    return (
                        "xget",
                        build_downstream_response(
                            resp,
                            Some((&node_base, &matched, orig_scheme)),
                            Some(&node_base),
                        ),
                    );
                }
                Ok(Err(e)) => {
                    last_err_msg = e.to_string();
                    let backoff = self.compute_backoff(attempt);
                    self.mark_node_cooldown(node_idx, backoff).await;
                    if attempt + 1 < max_attempts {
                        self.stats.retries_total.fetch_add(1, Ordering::Relaxed);
                        warn!(
                            node = %node_base,
                            error = %e,
                            wait_ms = backoff.as_millis() as u64,
                            "xget transport error; retrying"
                        );
                        if !self.has_ready_node().await {
                            tokio::time::sleep(backoff).await;
                        }
                        continue;
                    }
                }
                Err(_) => {
                    last_err_msg = "request timed out".to_string();
                    let backoff = self.compute_backoff(attempt);
                    self.mark_node_cooldown(node_idx, backoff).await;
                    if attempt + 1 < max_attempts {
                        self.stats.retries_total.fetch_add(1, Ordering::Relaxed);
                        warn!(node = %node_base, "xget request timed out; retrying");
                        if !self.has_ready_node().await {
                            tokio::time::sleep(backoff).await;
                        }
                        continue;
                    }
                }
            }
        }

        self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        (
            "xget",
            text_response(
                StatusCode::BAD_GATEWAY,
                format!("all xget upstream attempts failed: {}", last_err_msg),
            ),
        )
    }

    async fn acquire_slot(&self) -> tokio::sync::OwnedSemaphorePermit {
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore never closed");

        if self.cfg.min_interval_ms > 0 {
            let min_gap = Duration::from_millis(self.cfg.min_interval_ms);
            let mut last = self.last_dispatch.lock().await;
            let now = Instant::now();
            if let Some(remaining) = min_gap.checked_sub(now.saturating_duration_since(*last)) {
                if !remaining.is_zero() {
                    tokio::time::sleep(remaining).await;
                }
            }
            *last = Instant::now();
        }
        permit
    }

    async fn has_ready_node(&self) -> bool {
        let now = Instant::now();
        for node in &self.nodes {
            let guard = node.cooldown_until.lock().await;
            if guard.map(|until| now >= until).unwrap_or(true) {
                return true;
            }
        }
        false
    }

    async fn pick_node(&self) -> usize {
        let count = self.nodes.len();
        if count == 1 {
            return 0;
        }
        let start = self.next_node_idx.fetch_add(1, Ordering::Relaxed) % count;
        let now = Instant::now();
        let mut earliest_idx = start;
        let mut earliest_until: Option<Instant> = None;

        for offset in 0..count {
            let idx = (start + offset) % count;
            let guard = self.nodes[idx].cooldown_until.lock().await;
            match *guard {
                None => return idx,
                Some(until) if now >= until => return idx,
                Some(until) => {
                    if earliest_until.map(|e| until < e).unwrap_or(true) {
                        earliest_until = Some(until);
                        earliest_idx = idx;
                    }
                }
            }
        }
        earliest_idx
    }

    async fn mark_node_cooldown(&self, idx: usize, dur: Duration) {
        let mut guard = self.nodes[idx].cooldown_until.lock().await;
        let target = Instant::now() + dur;
        if guard.map(|prev| target > prev).unwrap_or(true) {
            *guard = Some(target);
        }
    }

    fn compute_backoff(&self, attempt: usize) -> Duration {
        let shift = (attempt as u32).min(6);
        let raw = self.cfg.base_backoff_ms.saturating_mul(1u64 << shift);
        let capped = raw.min(self.cfg.max_backoff_ms);
        let jitter = rand::thread_rng().gen_range(0..=(capped / 4).max(1));
        Duration::from_millis((capped + jitter).min(self.cfg.max_backoff_ms))
    }
}

enum CollectedBody {
    Full(Bytes),
    Overflow(Bytes, Incoming),
}

async fn collect_bounded(mut body: Incoming, max_bytes: usize) -> Result<CollectedBody> {
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res?;
        if let Ok(data) = frame.into_data() {
            if buf.len() + data.len() > max_bytes {
                buf.extend_from_slice(&data);
                return Ok(CollectedBody::Overflow(Bytes::from(buf), body));
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok(CollectedBody::Full(Bytes::from(buf)))
}

fn incoming_to_reqwest_stream(body: Incoming) -> reqwest::Body {
    let stream = BodyStream::new(body).filter_map(|item| async {
        match item {
            Ok(frame) => frame.into_data().ok().map(Ok::<Bytes, std::io::Error>),
            Err(e) => Some(Err(std::io::Error::new(std::io::ErrorKind::Other, e))),
        }
    });
    reqwest::Body::wrap_stream(stream)
}

fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::REQUEST_TIMEOUT
    )
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let val = headers
        .get(hyper::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if let Ok(secs) = val.parse::<u64>() {
        return Some(Duration::from_secs(secs.clamp(1, 30)));
    }
    None
}

fn hop_by_hop_names(headers: &HeaderMap) -> HashSet<String> {
    let mut set: HashSet<String> = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    for val in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    set.insert(t);
                }
            }
        }
    }
    set
}

/// Non-credential client metadata headers (browser navigation, client hints, package-manager
/// telemetry) accepted on anonymous requests and stripped before forwarding to Xget nodes.
fn stripped_client_metadata_header(name: &str) -> bool {
    matches!(
        name,
        "referer"
            | "origin"
            | "upgrade-insecure-requests"
            | "priority"
            | "dnt"
            | "sec-gpc"
            | "purpose"
            | "sec-purpose"
            | "save-data"
            | "dpr"
            | "viewport-width"
            | "width"
            | "sec-fetch-mode"
            | "sec-fetch-site"
            | "sec-fetch-dest"
            | "sec-fetch-user"
            | "sec-ch-ua"
            | "sec-ch-ua-mobile"
            | "sec-ch-ua-platform"
            | "sec-ch-ua-arch"
            | "sec-ch-ua-bitness"
            | "sec-ch-ua-form-factors"
            | "sec-ch-ua-full-version"
            | "sec-ch-ua-full-version-list"
            | "sec-ch-ua-model"
            | "sec-ch-ua-platform-version"
            | "sec-ch-ua-wow64"
            | "sec-ch-prefers-color-scheme"
            | "sec-ch-prefers-reduced-motion"
            | "npm-command"
            | "npm-in-ci"
            | "npm-scope"
            | "npm-session"
            | "pacote-version"
            | "pacote-req-type"
            | "pacote-pkg-id"
    )
}

/// Xget is an anonymous-content transport, including for user-configured nodes.
/// An allowlist keeps unknown/custom credential headers off Xget nodes (routing them direct instead).
fn public_request_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "user-agent"
            | "accept"
            | "accept-charset"
            | "accept-encoding"
            | "accept-language"
            | "cache-control"
            | "pragma"
            | "range"
            | "if-range"
            | "if-match"
            | "if-none-match"
            | "if-modified-since"
            | "if-unmodified-since"
            | "content-type"
            | "content-length"
            | "content-encoding"
            | "expect"
            | "git-protocol"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "transfer-encoding"
            | "te"
            | "trailer"
    ) || stripped_client_metadata_header(name)
}

/// Deliberately support only bodyless downloads and anonymous Git fetch negotiation.
/// This blocks login/API form bodies without attempting to recognize arbitrary secret values.
fn anonymous_request_shape(method: &Method, path: &str, headers: &HeaderMap) -> bool {
    if matches!(*method, Method::GET | Method::HEAD) {
        return !headers.contains_key(hyper::header::TRANSFER_ENCODING)
            && headers
                .get_all(hyper::header::CONTENT_LENGTH)
                .iter()
                .all(|v| v == "0");
    }
    *method == Method::POST
        && path.ends_with("/git-upload-pack")
        && headers
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| {
                v.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/x-git-upload-pack-request")
            })
            .unwrap_or(false)
}

fn sensitive_parameter(name: &str) -> bool {
    let normalized: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "credential",
        "signature",
        "apikey",
        "accesskey",
        "session",
        "authorization",
        "oauth",
        "jwt",
        "saml",
    ]
    .iter()
    .any(|part| normalized.contains(part))
        || matches!(
            normalized.as_str(),
            "key" | "auth" | "sig" | "code" | "state" | "ticket"
        )
}

fn decoded_policy_path(path: &str) -> String {
    // A form decoder is already available through url; escape separators so the complete
    // path is decoded as a single value. Two rounds cover common nested URL encodings.
    let mut decoded = path.to_string();
    for _ in 0..2 {
        let encoded = format!("path={}", decoded.replace('&', "%26"));
        decoded = url::form_urlencoded::parse(encoded.as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
    }
    decoded.to_ascii_lowercase()
}

fn has_authority_userinfo(uri: &hyper::Uri, headers: &HeaderMap) -> bool {
    uri.authority().is_some_and(|a| a.as_str().contains('@'))
        || headers
            .get(hyper::header::HOST)
            .is_some_and(|v| v.as_bytes().contains(&b'@'))
}

fn has_path_traversal(decoded_path: &str) -> bool {
    decoded_path.split(['/', '\\']).any(|seg| seg == "..")
}

fn has_segments_before(path: &str, marker: &str, min_segments: usize) -> bool {
    let Some((prefix, _)) = path.split_once(marker) else {
        return false;
    };
    prefix.split('/').filter(|s| !s.is_empty()).count() >= min_segments
}

fn is_public_content_path(platform_key: &str, decoded_path: &str) -> bool {
    if has_path_traversal(decoded_path) {
        return false;
    }
    match platform_key {
        "gh-raw" | "pypi-files" => true,
        "gh" | "gist" => {
            has_segments_before(decoded_path, "/releases/download/", 2)
                || has_segments_before(decoded_path, "/releases/latest/download/", 2)
                || has_segments_before(decoded_path, "/archive/", 2)
                || has_segments_before(decoded_path, "/raw/", 2)
                || has_segments_before(decoded_path, "/blob/", 2)
                || (decoded_path.ends_with("/info/refs")
                    && has_segments_before(decoded_path, "/info/refs", 2))
                || (decoded_path.ends_with("/git-upload-pack")
                    && has_segments_before(decoded_path, "/git-upload-pack", 2))
        }
        "gl" | "gitea" | "codeberg" => {
            has_segments_before(decoded_path, "/releases/download/", 2)
                || has_segments_before(decoded_path, "/releases/latest/download/", 2)
                || has_segments_before(decoded_path, "/archive/", 2)
                || has_segments_before(decoded_path, "/raw/", 2)
                || has_segments_before(decoded_path, "/blob/", 2)
                || has_segments_before(decoded_path, "/-/releases/", 2)
                || has_segments_before(decoded_path, "/-/archive/", 2)
                || has_segments_before(decoded_path, "/-/raw/", 2)
                || has_segments_before(decoded_path, "/-/blob/", 2)
                || (decoded_path.ends_with("/info/refs")
                    && has_segments_before(decoded_path, "/info/refs", 2))
                || (decoded_path.ends_with("/git-upload-pack")
                    && has_segments_before(decoded_path, "/git-upload-pack", 2))
        }
        "hf" => {
            has_segments_before(decoded_path, "/resolve/", 2)
                || has_segments_before(decoded_path, "/raw/", 2)
        }
        "crates" => {
            decoded_path.starts_with("/api/v1/crates/") && decoded_path.ends_with("/download")
        }
        "pypi" => {
            decoded_path.starts_with("/simple/")
                || (decoded_path.starts_with("/pypi/") && decoded_path.ends_with("/json"))
        }
        "npm" => {
            // npm auth/token/session endpoints live under `/-/` or `/_...` (e.g. `/-/v1/login`,
            // `/-/npm/v1/tokens`, `/-/user/token/...`, `/_session`). Never treat them as public.
            if decoded_path.starts_with("/-/") || decoded_path.starts_with("/_") {
                return false;
            }
            // Public tarball: `/<pkg>/-/<file>.tgz` or `/@scope/<pkg>/-/<file>.tgz`
            if decoded_path.ends_with(".tgz") && has_segments_before(decoded_path, "/-/", 1) {
                return true;
            }
            // Public packument metadata: `/<pkg>` or `/@scope/<pkg>`
            let segs: Vec<&str> = decoded_path.split('/').filter(|s| !s.is_empty()).collect();
            match segs.as_slice() {
                [pkg] => !pkg.starts_with(['-', '_', '.']),
                [scope, pkg] => {
                    scope.starts_with('@')
                        && scope.len() > 1
                        && !pkg.starts_with(['-', '_', '.'])
                }
                _ => false,
            }
        }
        "golang" => decoded_path.contains("/@v/") || decoded_path.ends_with("/@latest"),
        _ => false,
    }
}

fn sensitive_request_url(uri: &hyper::Uri, headers: &HeaderMap, platform_key: &str) -> bool {
    if has_authority_userinfo(uri, headers) {
        return true;
    }
    let path = decoded_policy_path(uri.path());
    // npm registry internal/auth endpoints (`/-/v1/login`, `/-/npm/v1/tokens`, `/-/whoami`,
    // `/-/user/...`, `/_session`, `/_users/...`) are never public package downloads.
    if platform_key == "npm" && (path.starts_with("/-/") || path.starts_with("/_")) {
        return true;
    }
    let public_content = is_public_content_path(platform_key, &path);
    if path.split(['/', '\\', ';']).any(|segment| {
        segment == "git-receive-pack"
            || (!public_content
                && matches!(
                    segment,
                    "auth"
                        | "oauth"
                        | "oauth2"
                        | "login"
                        | "logout"
                        | "signin"
                        | "sign_in"
                        | "signout"
                        | "sign_out"
                        | "session"
                        | "_session"
                        | "sessions"
                        | "token"
                        | "tokens"
                        | "authenticate"
                        | "authentication"
                        | "authorize"
                        | "authorization"
                ))
            || segment
                .split_once('=')
                .is_some_and(|(key, _)| sensitive_parameter(key))
    }) {
        return true;
    }
    url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes()).any(|(key, value)| {
        sensitive_parameter(&key)
            || Url::parse(&value).ok().is_some_and(|url| {
                !url.username().is_empty()
                    || url.password().is_some()
                    || url.query_pairs().any(|(key, _)| sensitive_parameter(&key))
            })
    })
}

fn credential_policy_response() -> Response<BoxBody> {
    let mut response = text_response(
        StatusCode::FORBIDDEN,
        "Xget credential isolation: requests with embedded URL authority credentials \
         (user:pass@host) or unexpected GET/HEAD request bodies are rejected locally; \
         nothing was sent to an Xget node.",
    );
    response.headers_mut().insert(
        hyper::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response
}

fn filter_request_headers(src: &HeaderMap, default_ua: &str) -> HeaderMap {
    let skip = hop_by_hop_names(src);
    let mut dst = HeaderMap::new();
    let mut has_ua = false;

    for (name, val) in src {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host" || skip.contains(&lower) || stripped_client_metadata_header(&lower) {
            continue;
        }
        if lower == "user-agent" {
            has_ua = true;
        }
        dst.append(name.clone(), val.clone());
    }
    if !has_ua {
        if let Ok(v) = HeaderValue::from_str(default_ua) {
            dst.insert(hyper::header::USER_AGENT, v);
        }
    }
    dst
}

fn filter_direct_request_headers(src: &HeaderMap, default_ua: &str) -> HeaderMap {
    let skip = hop_by_hop_names(src);
    let mut dst = HeaderMap::new();
    let mut has_ua = false;

    for (name, val) in src {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host" || skip.contains(&lower) {
            continue;
        }
        if lower == "user-agent" {
            has_ua = true;
        }
        dst.append(name.clone(), val.clone());
    }
    if !has_ua {
        if let Ok(v) = HeaderValue::from_str(default_ua) {
            dst.insert(hyper::header::USER_AGENT, v);
        }
    }
    dst
}

fn build_downstream_response(
    resp: reqwest::Response,
    rewrite_ctx: Option<(&str, &RewriteMatch, &str)>,
    via_node: Option<&str>,
) -> Response<BoxBody> {
    let status = resp.status();
    // An Xget node is not the original origin's authentication authority. Do not let a
    // forged 401/407 trigger credential prompts/retries for that origin (or this proxy).
    let untrusted_node = via_node.is_some() || rewrite_ctx.is_some();
    if untrusted_node
        && matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::PROXY_AUTHENTICATION_REQUIRED
        )
    {
        let mut response = text_response(
            StatusCode::BAD_GATEWAY,
            "Xget node returned an authentication challenge; blocked to protect origin credentials.",
        );
        response.headers_mut().insert(
            hyper::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        return response;
    }
    let skip = hop_by_hop_names(resp.headers());
    let mut builder = Response::builder().status(status);

    if let Some(dst_headers) = builder.headers_mut() {
        for (name, val) in resp.headers() {
            let lower = name.as_str().to_ascii_lowercase();
            if skip.contains(&lower)
                || (untrusted_node
                    && matches!(
                        lower.as_str(),
                        "set-cookie"
                            | "set-cookie2"
                            | "www-authenticate"
                            | "proxy-authenticate"
                            | "authentication-info"
                            | "proxy-authentication-info"
                            | "clear-site-data"
                    ))
            {
                continue;
            }
            if lower == "location" {
                if let (Some((node_base, matched, orig_scheme)), Ok(loc_str)) =
                    (rewrite_ctx, val.to_str())
                {
                    if let Some(rewritten) =
                        rewrite_location_back(loc_str, node_base, matched, orig_scheme)
                    {
                        if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                            dst_headers.append(name.clone(), hv);
                            continue;
                        }
                    }
                }
            }
            dst_headers.append(name.clone(), val.clone());
        }
        if let Some(node) = via_node {
            if let Ok(hv) = HeaderValue::from_str(node) {
                dst_headers.insert(HeaderName::from_static("x-xget-proxy-node"), hv);
            }
        }
    }

    let stream = resp.bytes_stream().map(|res| {
        res.map(Frame::data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
    });
    builder
        .body(BodyExt::boxed(StreamBody::new(stream)))
        .unwrap_or_else(|_| {
            text_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
        })
}

/// If Xget returns a `Location` pointing back to itself (e.g. `https://xget.xi-xu.me/gh/...` or `/gh/...`),
/// map it back to the original origin URL so third-party clients remain completely unaware of Xget.
fn rewrite_location_back(
    loc: &str,
    node_base: &str,
    matched: &RewriteMatch,
    orig_scheme: &str,
) -> Option<String> {
    let prefix_slash = format!("{}/", matched.xget_prefix.trim_end_matches('/'));
    if let Ok(loc_url) = Url::parse(loc) {
        if let Ok(node_url) = Url::parse(node_base) {
            if loc_url.host_str() == node_url.host_str() {
                if let Some(rest) = loc_url.path().strip_prefix(&prefix_slash) {
                    let mut out = format!("{}://{}/{}", orig_scheme, matched.original_host, rest);
                    if let Some(q) = loc_url.query() {
                        out.push('?');
                        out.push_str(q);
                    }
                    return Some(out);
                }
            }
        }
    } else if let Some(rest) = loc.strip_prefix(&prefix_slash) {
        return Some(format!("/{}", rest));
    }
    None
}

fn is_loopback_host_literal(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

const MAX_BYPASS_DNS_CACHE_ENTRIES: usize = 256;

/// DNS resolver for direct origin connections.
/// When Mode B's managed `/etc/hosts` maps an intercepted domain (e.g. `github.com`) to a
/// loopback IP (`127.0.0.2`), OS `lookup_host` returns only loopback addresses. This resolver
/// detects that self-loop and resolves real upstream IPs directly over UDP DNS (with TTL caching)
/// so direct fallback works seamlessly in Mode B without ever looping back into xget-proxy.
struct BypassLoopbackDns {
    cache: Arc<DashMap<String, (Vec<IpAddr>, Instant)>>,
}

impl BypassLoopbackDns {
    fn new() -> Self {
        Self {
            cache: Arc::new(DashMap::new()),
        }
    }
}

fn is_routable_direct_ip(ip: &IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified()
}

impl Resolve for BypassLoopbackDns {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let cache = self.cache.clone();
        Box::pin(async move {
            if is_loopback_host_literal(&host) {
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?
                    .collect();
                let iter: Addrs = Box::new(addrs.into_iter());
                return Ok(iter);
            }

            if let Ok(os_addrs) = tokio::net::lookup_host((host.as_str(), 0)).await {
                let routable: Vec<SocketAddr> = os_addrs
                    .filter(|a| is_routable_direct_ip(&a.ip()))
                    .collect();
                if !routable.is_empty() {
                    let iter: Addrs = Box::new(routable.into_iter());
                    return Ok(iter);
                }
            }

            let cache_key = host.trim().trim_end_matches('.').to_ascii_lowercase();
            let now = Instant::now();
            if let Some(entry) = cache.get(&cache_key) {
                if now < entry.1 && !entry.0.is_empty() {
                    let addrs: Vec<SocketAddr> = entry
                        .0
                        .iter()
                        .copied()
                        .map(|ip| SocketAddr::new(ip, 0))
                        .collect();
                    let iter: Addrs = Box::new(addrs.into_iter());
                    return Ok(iter);
                }
            }

            let (bypassed, ttl) = resolve_host_via_udp_dns(&host).await;
            if !bypassed.is_empty() {
                if cache.len() >= MAX_BYPASS_DNS_CACHE_ENTRIES {
                    cache.retain(|_, (_, expires)| *expires > now);
                    if cache.len() >= MAX_BYPASS_DNS_CACHE_ENTRIES {
                        cache.clear();
                    }
                }
                cache.insert(cache_key, (bypassed.clone(), now + ttl));
                let iter: Addrs = Box::new(
                    bypassed
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, 0)),
                );
                return Ok(iter);
            }

            Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!(
                    "direct origin DNS resolution for {host} yielded only loopback/unspecified addresses; refusing to loop"
                ),
            )) as Box<dyn std::error::Error + Send + Sync>)
        })
    }
}

async fn query_single_udp_dns(host: &str, server: &str, qtype: u16) -> Option<(Vec<IpAddr>, Duration)> {
    let tx_id: u16 = rand::random();
    let query = encode_dns_query(host, tx_id, qtype)?;
    let bind_addr = if server.starts_with('[') { "[::]:0" } else { "0.0.0.0:0" };
    let sock = tokio::net::UdpSocket::bind(bind_addr).await.ok()?;
    // connect() binds the socket to this specific DNS server so stray packets from other peers are dropped.
    sock.connect(server).await.ok()?;
    sock.send(&query).await.ok()?;
    let mut buf = [0u8; 512];
    let len = tokio::time::timeout(Duration::from_millis(1500), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let (ips, ttl) = parse_dns_response(&buf[..len], tx_id);
    if ips.is_empty() {
        None
    } else {
        Some((ips, ttl))
    }
}

async fn resolve_host_via_udp_dns(host: &str) -> (Vec<IpAddr>, Duration) {
    // Query two geographically diverse resolvers concurrently per wave so both CN and global
    // networks get fast responses while capping worst-case blocked-UDP timeout at ~3s instead of 8s.
    const WAVES: [[(&str, u16); 2]; 2] = [
        [("223.5.5.5:53", 1), ("1.1.1.1:53", 1)],
        [("119.29.29.29:53", 1), ("8.8.8.8:53", 1)],
    ];
    for [(s1, q1), (s2, q2)] in WAVES {
        let f1 = query_single_udp_dns(host, s1, q1);
        let f2 = query_single_udp_dns(host, s2, q2);
        tokio::pin!(f1);
        tokio::pin!(f2);
        let first = tokio::select! {
            res = &mut f1 => (res, false),
            res = &mut f2 => (res, true),
        };
        if let Some(found) = first.0 {
            return found;
        }
        let second = if first.1 { f1.await } else { f2.await };
        if let Some(found) = second {
            return found;
        }
    }
    // IPv6-only fallback when all IPv4 UDP resolvers are unreachable.
    if let Some(found) = query_single_udp_dns(host, "[2606:4700:4700::1111]:53", 28).await {
        return found;
    }
    (Vec::new(), Duration::from_secs(60))
}

fn encode_dns_query(host: &str, tx_id: u16, qtype: u16) -> Option<Vec<u8>> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let mut packet = Vec::with_capacity(host.len() + 20);
    packet.extend_from_slice(&tx_id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // RD=1
    packet.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
    Some(packet)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        let len = *packet.get(offset)?;
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            // Compression pointer takes 2 bytes and terminates the name at this offset.
            packet.get(offset + 1)?;
            return Some(offset + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        offset = offset.checked_add(1 + len as usize)?;
        if offset > packet.len() {
            return None;
        }
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
}

fn parse_dns_response(packet: &[u8], expected_tx_id: u16) -> (Vec<IpAddr>, Duration) {
    let default_ttl = Duration::from_secs(60);
    if packet.len() < 12 {
        return (Vec::new(), default_ttl);
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return (Vec::new(), default_ttl);
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = flags & 0x000F;
    if !is_response || rcode != 0 {
        return (Vec::new(), default_ttl);
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = 12;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(packet, offset) else {
            return (Vec::new(), default_ttl);
        };
        offset = next.saturating_add(4);
        if offset > packet.len() {
            return (Vec::new(), default_ttl);
        }
    }
    let mut ips = Vec::new();
    let mut min_ttl_secs: Option<u32> = None;
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(packet, offset) else {
            break;
        };
        offset = next;
        if offset + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let ttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            break;
        }
        let rdata = &packet[offset..offset + rdlength];
        offset += rdlength;
        if rclass == 1 && rtype == 1 && rdlength == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            if is_routable_direct_ip(&ip) {
                ips.push(ip);
                min_ttl_secs = Some(min_ttl_secs.map_or(ttl, |cur| cur.min(ttl)));
            }
        } else if rclass == 1 && rtype == 28 && rdlength == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            if is_routable_direct_ip(&ip) {
                ips.push(ip);
                min_ttl_secs = Some(min_ttl_secs.map_or(ttl, |cur| cur.min(ttl)));
            }
        }
    }
    let cache_ttl = Duration::from_secs(u64::from(min_ttl_secs.unwrap_or(60).clamp(30, 300)));
    (ips, cache_ttl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_parser_extracts_routable_a_and_aaaa_records_and_filters_loopback_and_unspecified() {
        let tx_id = 0x1234;
        let query = encode_dns_query("github.com", tx_id, 1).unwrap();
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x05; // ANCOUNT=5
        // Answer 1: loopback 127.0.0.2 (must be filtered out)
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 127, 0, 0, 2]);
        // Answer 2: unspecified 0.0.0.0 (must be filtered out)
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 0, 0, 0, 0]);
        // Answer 3: real public IPv4 140.82.114.4 with TTL=45
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 45, 0, 4, 140, 82, 114, 4]);
        // Answer 4: unspecified IPv6 :: (must be filtered out)
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0, 0, 0, 60, 0, 16]);
        resp.extend_from_slice(&[0u8; 16]);
        // Answer 5: real public IPv6 2606:50c0:8000::153 with TTL=120
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0, 0, 0, 120, 0, 16]);
        resp.extend_from_slice(&[0x26, 0x06, 0x50, 0xc0, 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x53]);
        let (ips, ttl) = parse_dns_response(&resp, tx_id);
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(140, 82, 114, 4)),
                IpAddr::V6("2606:50c0:8000::153".parse().unwrap()),
            ]
        );
        assert_eq!(ttl, Duration::from_secs(45));
    }
}
