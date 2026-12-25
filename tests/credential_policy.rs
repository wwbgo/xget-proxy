//! Credential-isolation tests use loopback HTTP only and synthetic values, never real credentials.
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use xget_proxy::config::{RoutingConfig, XgetConfig};
use xget_proxy::history::HistoryStore;
use xget_proxy::router::Router;
use xget_proxy::stats::ProxyStats;
use xget_proxy::upstream::UpstreamEngine;

struct Harness {
    proxy: String,
    xget_hits: Arc<AtomicUsize>,
    origin_hits: Arc<AtomicUsize>,
    history: Arc<HistoryStore>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Harness {
    async fn start(node_status: StatusCode) -> Self {
        Self::start_with_statuses(node_status, StatusCode::OK).await
    }

    async fn start_with_statuses(node_status: StatusCode, origin_status: StatusCode) -> Self {
        let xget_hits = Arc::new(AtomicUsize::new(0));
        let origin_hits = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        let mut nodes = Vec::new();
        for _ in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            nodes.push(format!("http://{}", listener.local_addr().unwrap()));
            let xget_hits = xget_hits.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let xget_hits = xget_hits.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let xget_hits = xget_hits.clone();
                            async move {
                                xget_hits.fetch_add(1, Ordering::SeqCst);
                                let path = req.uri().to_string();
                                let protocol = req.headers().get("git-protocol").cloned();
                                let metadata_leaked = [
                                    "sec-fetch-mode",
                                    "sec-ch-ua",
                                    "sec-ch-ua-full-version-list",
                                    "upgrade-insecure-requests",
                                    "priority",
                                    "dnt",
                                    "sec-gpc",
                                    "origin",
                                    "sec-purpose",
                                    "referer",
                                    "npm-command",
                                    "npm-in-ci",
                                    "npm-scope",
                                    "npm-session",
                                    "pacote-version",
                                    "pacote-req-type",
                                    "pacote-pkg-id",
                                ]
                                .iter()
                                .any(|name| req.headers().contains_key(*name));
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let mut response = Response::builder()
                                    .status(node_status)
                                    .header("content-type", "application/x-git-upload-pack-result")
                                    .header("set-cookie", "synthetic=unused; Path=/")
                                    .header("set-cookie2", "synthetic=unused; Version=1")
                                    .header("www-authenticate", "Basic realm=synthetic")
                                    .header("proxy-authenticate", "Basic realm=synthetic")
                                    .header("authentication-info", "nextnonce=synthetic")
                                    .header("proxy-authentication-info", "nextnonce=synthetic")
                                    .header("clear-site-data", "\"cookies\"")
                                    .header(
                                        "x-test-browser-metadata",
                                        if metadata_leaked { "leaked" } else { "absent" },
                                    );
                                if let Some(protocol) = protocol {
                                    response = response.header("git-protocol", protocol);
                                }
                                Ok::<_, Infallible>(
                                    response
                                        .body(Full::new(Bytes::from(format!(
                                            "path={path};body={}",
                                            String::from_utf8_lossy(&body)
                                        ))))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }));
        }

        // Mock direct origin reachable via passthrough_proxy (for loopback HTTP testing without live DNS/internet).
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_proxy_url = format!("http://{}", origin_listener.local_addr().unwrap());
        let origin_hits_clone = origin_hits.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let (stream, _) = origin_listener.accept().await.unwrap();
                let origin_hits = origin_hits_clone.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let origin_hits = origin_hits.clone();
                        async move {
                            origin_hits.fetch_add(1, Ordering::SeqCst);
                            let uri = req.uri().to_string();
                            let has_cookie = req.headers().contains_key("cookie");
                            let has_auth = req.headers().contains_key("authorization");
                            let has_referer = req.headers().contains_key("referer");
                            let has_origin = req.headers().contains_key("origin");
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(origin_status)
                                    .header("set-cookie", "origin-session=ok; Path=/")
                                    .header("www-authenticate", "Basic realm=origin")
                                    .header("x-origin-reached", "true")
                                    .header("x-origin-has-cookie", if has_cookie { "yes" } else { "no" })
                                    .header("x-origin-has-auth", if has_auth { "yes" } else { "no" })
                                    .header("x-origin-has-referer", if has_referer { "yes" } else { "no" })
                                    .header("x-origin-has-origin", if has_origin { "yes" } else { "no" })
                                    .body(Full::new(Bytes::from(format!(
                                        "origin={uri};body={}",
                                        String::from_utf8_lossy(&body)
                                    ))))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        }));

        let cfg = XgetConfig {
            nodes,
            min_interval_ms: 0,
            max_retries: 1,
            base_backoff_ms: 1,
            max_backoff_ms: 1,
            request_timeout_secs: 3,
            max_retry_body_bytes: 16,
            ..XgetConfig::default()
        };
        let router = Arc::new(Router::from_config(&RoutingConfig::default(), &cfg.nodes));
        let history = Arc::new(HistoryStore::default());
        let engine = Arc::new(
            UpstreamEngine::new_with_options(
                cfg,
                router,
                Arc::new(ProxyStats::default()),
                history.clone(),
                Some(origin_proxy_url),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let direct_base = engine.node_urls()[0].clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let engine = engine.clone();
                let direct_base = direct_base.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let engine = engine.clone();
                        let direct_base = direct_base.clone();
                        async move {
                            if req.uri().path().starts_with("/_direct/") {
                                let target = format!("{}{}", direct_base, req.uri());
                                return Ok::<_, Infallible>(
                                    engine.forward_direct(req, &target).await,
                                );
                            }
                            let target_host = req
                                .headers()
                                .get("x-test-host")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("github.com")
                                .to_owned();
                            let mut req = req;
                            req.headers_mut().remove("x-test-host");
                            Ok::<_, Infallible>(
                                engine.handle_intercepted(req, &target_host, "http").await,
                            )
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
                });
            }
        }));
        Self {
            proxy,
            xget_hits,
            origin_hits,
            history,
            tasks,
        }
    }

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap()
    }
}

#[tokio::test]
async fn anonymous_release_download_strips_browser_metadata_before_dispatch() {
    let harness = Harness::start(StatusCode::OK).await;
    let response = harness
        .client()
        .get(format!(
            "{}/org/repo/releases/download/v1/App.dmg",
            harness.proxy
        ))
        .header("sec-fetch-mode", "navigate")
        .header("sec-ch-ua", "synthetic-browser")
        .header("sec-ch-ua-full-version-list", "\"Edge\";v=\"131\"")
        .header("upgrade-insecure-requests", "1")
        .header("priority", "u=0, i")
        .header("dnt", "1")
        .header("sec-gpc", "1")
        .header("origin", "https://github.com")
        .header("sec-purpose", "prefetch")
        .header("referer", "https://example.test/?token=fixture")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-test-browser-metadata"], "absent");
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 1);
    assert_eq!(harness.origin_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn anonymous_npm_request_accelerates_via_xget_and_strips_telemetry_headers() {
    let harness = Harness::start(StatusCode::OK).await;
    let response = harness
        .client()
        .get(format!("{}/lodash", harness.proxy))
        .header("x-test-host", "registry.npmjs.org")
        .header("npm-command", "view")
        .header("npm-in-ci", "false")
        .header("npm-scope", "")
        .header("npm-session", "0123456789abcdef")
        .header("pacote-version", "19.0.0")
        .header("pacote-req-type", "packument")
        .header("pacote-pkg-id", "registry:lodash")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-test-browser-metadata"], "absent");
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 1);
    assert_eq!(harness.origin_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn public_static_content_paths_containing_auth_or_token_segments_accelerate_via_xget() {
    let harness = Harness::start(StatusCode::OK).await;
    let client = harness.client();
    for (host, path) in [
        ("raw.githubusercontent.com", "/org/repo/main/src/auth/mod.rs"),
        ("github.com", "/org/auth/releases/download/v1/app.zip"),
        ("crates.io", "/api/v1/crates/oauth2/4.4.2/download"),
        ("pypi.org", "/simple/token/"),
        ("registry.npmjs.org", "/oauth2"),
        ("registry.npmjs.org", "/@auth/core"),
        ("registry.npmjs.org", "/oauth2/-/oauth2-1.0.0.tgz"),
        ("registry.npmjs.org", "/@auth/core/-/core-1.0.0.tgz"),
        ("huggingface.co", "/org/model/resolve/main/auth/config.json"),
    ] {
        let response = client
            .get(format!("{}{path}", harness.proxy))
            .header("x-test-host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{host}{path}");
        assert!(
            response.headers().get("x-xget-proxy-node").is_some(),
            "expected xget route for {host}{path}"
        );
    }
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 9);
    assert_eq!(harness.origin_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn npm_internal_auth_endpoints_and_git_path_traversal_never_route_to_xget() {
    let harness = Harness::start(StatusCode::OK).await;
    let client = harness.client();
    let sensitive_cases = [
        ("registry.npmjs.org", "/-/v1/login"),
        ("registry.npmjs.org", "/-/npm/v1/tokens"),
        ("registry.npmjs.org", "/-/user/token/synthetic-secret"),
        ("registry.npmjs.org", "/_session"),
        ("github.com", "/login/raw/main/file"),
        ("github.com", "/org/repo/raw/../../login"),
        ("github.com", "/org/repo/blob/%2e%2e/%2e%2e/oauth/token"),
    ];
    for (host, path) in sensitive_cases {
        let response = client
            .get(format!("{}{path}", harness.proxy))
            .header("x-test-host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{host}{path}");
        assert_eq!(
            response.headers().get("x-origin-reached").unwrap(),
            "true",
            "expected direct origin fallback for {host}{path}"
        );
        assert!(
            response.headers().get("x-xget-proxy-node").is_none(),
            "must NOT route sensitive path to xget: {host}{path}"
        );
    }
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        harness.origin_hits.load(Ordering::SeqCst),
        sensitive_cases.len()
    );
}

#[tokio::test]
async fn passthrough_proxy_rejects_unsupported_schemes() {
    let cfg = XgetConfig::default();
    let router = Arc::new(Router::from_config(&RoutingConfig::default(), &cfg.nodes));
    for bad in [
        "socks5://127.0.0.1:7897",
        "ftp://127.0.0.1:21",
        "mailto:user@example.com",
        "not-a-valid-url",
    ] {
        let res = UpstreamEngine::new_with_options(
            cfg.clone(),
            router.clone(),
            Arc::new(ProxyStats::default()),
            Arc::new(HistoryStore::default()),
            Some(bad.to_string()),
        );
        assert!(res.is_err(), "expected error for invalid passthrough_proxy: {bad}");
    }
}

#[tokio::test]
async fn credential_headers_bypass_xget_and_forward_directly_to_origin_without_logging_secrets() {
    let harness = Harness::start(StatusCode::OK).await;
    let client = harness.client();
    let headers = [
        "authorization",
        "cookie",
        "cookie2",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "private-token",
        "x-auth-token",
        "x-amz-security-token",
        "x-access-token",
        "x-custom-credential",
        "x-unrecognized-header",
    ];
    for name in headers {
        let response = client
            .get(format!(
                "{}/org/repo.git/info/refs?service=git-upload-pack",
                harness.proxy
            ))
            .header(name, "synthetic-not-a-real-secret")
            .header("referer", "https://github.com/org/repo")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "header: {name}");
        assert_eq!(
            response.headers().get("x-origin-reached").unwrap(),
            "true",
            "header: {name}"
        );
        assert!(
            response.headers().get("x-xget-proxy-node").is_none(),
            "must not dispatch via xget for header: {name}"
        );
        assert_eq!(
            response.headers().get("x-origin-has-referer").unwrap(),
            "yes",
            "direct origin fallback should preserve referer for header: {name}"
        );
        if name == "cookie" {
            assert_eq!(
                response.headers().get("x-origin-has-cookie").unwrap(),
                "yes",
                "direct origin fallback must forward cookie to origin"
            );
        }
        if name == "authorization" {
            assert_eq!(
                response.headers().get("x-origin-has-auth").unwrap(),
                "yes",
                "direct origin fallback must forward authorization to origin"
            );
        }
    }
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 0);
    assert_eq!(harness.origin_hits.load(Ordering::SeqCst), headers.len());

    let history = serde_json::to_string(&harness.history.snapshot()).unwrap();
    assert!(!history.contains("synthetic-not-a-real-secret"));
    assert!(!history.contains("凭据请求头"));
    assert!(history.contains("\"route\":\"direct\""), "{history}");
}

#[tokio::test]
async fn authenticated_git_upload_pack_bypasses_xget_and_forwards_body_to_origin() {
    let harness = Harness::start(StatusCode::OK).await;
    let packet = "0014command=ls-refs\n00010000";
    let response = harness
        .client()
        .post(format!("{}/org/private-repo.git/git-upload-pack", harness.proxy))
        .header("authorization", "Basic c3ludGhldGljOnRva2Vu")
        .header("content-type", "application/x-git-upload-pack-request")
        .body(packet)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("x-origin-reached").unwrap(), "true");
    assert_eq!(response.headers().get("x-origin-has-auth").unwrap(), "yes");
    assert!(response.headers().get("x-xget-proxy-node").is_none());
    let body = response.text().await.unwrap();
    assert!(body.ends_with(packet), "{body}");
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 0);
    assert_eq!(harness.origin_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn xget_cannot_set_origin_cookies_or_authentication_state() {
    let harness = Harness::start(StatusCode::OK).await;
    let response = harness
        .client()
        .get(format!("{}/org/repo/archive", harness.proxy))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    for name in [
        "set-cookie",
        "set-cookie2",
        "www-authenticate",
        "proxy-authenticate",
        "authentication-info",
        "proxy-authentication-info",
        "clear-site-data",
    ] {
        assert!(
            response.headers().get(name).is_none(),
            "untrusted response header: {name}"
        );
    }
    assert!(response.headers().get("x-xget-proxy-node").is_some());
    assert!(response
        .text()
        .await
        .unwrap()
        .contains("/gh/org/repo/archive"));
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn xget_authentication_challenges_become_local_gateway_errors() {
    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
    ] {
        let harness = Harness::start(status).await;
        let response = harness
            .client()
            .get(format!("{}/org/repo/archive", harness.proxy))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(response.headers().get("www-authenticate").is_none());
        assert!(response.headers().get("proxy-authenticate").is_none());
        assert!(response.headers().get("set-cookie").is_none());
        assert!(response.text().await.unwrap().contains("Xget"));
        assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn anonymous_git_discovery_and_upload_pack_remain_intact() {
    let harness = Harness::start(StatusCode::OK).await;
    let client = harness.client();
    let discovery = client
        .get(format!(
            "{}/org/repo.git/info/refs?service=git-upload-pack",
            harness.proxy
        ))
        .header("git-protocol", "version=2")
        .send()
        .await
        .unwrap();
    assert_eq!(discovery.status(), StatusCode::OK);
    assert_eq!(discovery.headers()["git-protocol"], "version=2");
    assert!(discovery
        .text()
        .await
        .unwrap()
        .contains("/gh/org/repo.git/info/refs?service=git-upload-pack"));
    let packet = "0014command=ls-refs\n00010000";
    let response = client
        .post(format!("{}/org/repo.git/git-upload-pack", harness.proxy))
        .header("content-type", "application/x-git-upload-pack-request")
        .header("git-protocol", "version=2")
        .body(packet)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.unwrap();
    assert!(body.contains("/gh/org/repo.git/git-upload-pack"));
    assert!(body.ends_with(packet));
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn raw_request_credentials_bypass_xget_and_authority_userinfo_is_rejected() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let harness = Harness::start(StatusCode::OK).await;
    let addr = harness.proxy.strip_prefix("http://").unwrap();

    // Embedded credentials in URI authority must still be rejected locally without dispatching anywhere.
    {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET http://synthetic:unused@github.com/org/repo HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_to_string(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 0);
        assert_eq!(harness.origin_hits.load(Ordering::SeqCst), 0);
    }

    // Valid credentialed / non-public raw requests must bypass Xget and reach direct origin.
    for request in [
        "GET /org/repo HTTP/1.1\r\nHost: github.com\r\nCookie:\r\nConnection: close\r\n\r\n",
        "GET /org/repo HTTP/1.1\r\nHost: github.com\r\nAuthorization: synthetic\r\nConnection: close, authorization\r\n\r\n",
        "POST /org/repo HTTP/1.1\r\nHost: github.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\nsynthetic\r\n0\r\n\r\n",
    ] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_to_string(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("x-origin-reached: true"), "{response}");
        assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 0);
    }
    assert_eq!(harness.origin_hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn direct_origin_authentication_and_cookies_are_not_filtered() {
    let harness = Harness::start(StatusCode::UNAUTHORIZED).await;
    let response = harness
        .client()
        .get(format!("{}/_direct/origin", harness.proxy))
        .header("authorization", "synthetic")
        .header("cookie", "synthetic=unused")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().contains_key("set-cookie"));
    assert!(response.headers().contains_key("www-authenticate"));
    assert!(!response.headers().contains_key("x-xget-proxy-node"));
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http2_download_bodies_without_length_are_never_dispatched_to_xget() {
    let harness = Harness::start(StatusCode::OK).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap();
    // Both buffered and overflow paths must reject DATA even with no Content-Length.
    for body in ["tiny", "synthetic-body-larger-than-retry-buffer"] {
        let body = reqwest::Body::wrap_stream(futures_util::stream::once(async move {
            Ok::<_, std::io::Error>(Bytes::from_static(body.as_bytes()))
        }));
        let response = client
            .get(format!("{}/org/repo/archive", harness.proxy))
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 0);
        assert_eq!(harness.origin_hits.load(Ordering::SeqCst), 0);
    }
    let snapshot = harness.history.snapshot();
    assert_eq!(snapshot.len(), 2);
    for entry in &snapshot {
        assert_eq!(entry.route, "blocked");
        assert_eq!(entry.status, Some(403));
        assert!(entry.error.is_some());
    }
}

#[tokio::test]
async fn chunked_git_overflow_stream_keeps_payload_but_not_node_cookies() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let harness = Harness::start(StatusCode::OK).await;
    let mut stream = tokio::net::TcpStream::connect(harness.proxy.strip_prefix("http://").unwrap())
        .await
        .unwrap();
    let packet = "0014command=ls-refs\n00010000";
    let request = format!("POST /org/repo.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nContent-Type: application/x-git-upload-pack-request\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{packet}\r\n0\r\n\r\n", packet.len());
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stream.read_to_string(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let headers = response
        .split("\r\n\r\n")
        .next()
        .unwrap()
        .to_ascii_lowercase();
    assert!(!headers.contains("set-cookie"));
    assert!(!headers.contains("www-authenticate"));
    assert!(response.contains(packet));
    assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn sensitive_urls_and_authentication_bodies_bypass_xget_and_reach_direct_origin() {
    let harness = Harness::start(StatusCode::OK).await;
    let client = harness.client();
    let sensitive_paths = [
        "/org/repo/archive?access_token=synthetic",
        "/org/repo?%61pi%5Fkey=synthetic",
        "/org/repo?X-Amz-Signature=synthetic",
        "/org/repo?signature=synthetic",
        "/org/repo?key=synthetic",
        "/org/repo?password=synthetic",
        "/org/repo?auth=synthetic",
        "/org/repo?code=synthetic",
        "/org/repo?download=https%3A%2F%2Fsynthetic%3Aunused%40example.invalid%2Ffile",
        "/login",
        "/session",
        "/sessions",
        "/oauth/token",
        "/api/v1/authenticate",
        "/users/sign_in",
        "/user/login",
        "/%6Cogin",
        "/org/repo.git/git-receive-pack",
    ];
    for path in sensitive_paths {
        let response = client
            .get(format!("{}{path}", harness.proxy))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "path: {path}");
        assert_eq!(
            response.headers().get("x-origin-reached").unwrap(),
            "true",
            "path: {path}"
        );
        assert!(response.headers().get("x-xget-proxy-node").is_none());
        assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 0, "path: {path}");
    }
    let post_cases = [
        (
            reqwest::Method::POST,
            "/api/token-exchange",
            "application/json",
        ),
        (
            reqwest::Method::POST,
            "/org/repo",
            "application/x-www-form-urlencoded",
        ),
        (reqwest::Method::GET, "/org/repo", "application/json"),
        (
            reqwest::Method::POST,
            "/org/repo",
            "application/x-git-upload-pack-request",
        ),
        (
            reqwest::Method::POST,
            "/org/repo/git-upload-pack",
            "application/json",
        ),
    ];
    let post_count = post_cases.len();
    for (method, path, content_type) in post_cases {
        let response = client
            .request(method, format!("{}{path}", harness.proxy))
            .header("content-type", content_type)
            .header("origin", "https://github.com")
            .body("synthetic-not-a-real-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "path: {path}, type: {content_type}"
        );
        assert_eq!(response.headers().get("x-origin-reached").unwrap(), "true");
        assert_eq!(response.headers().get("x-origin-has-origin").unwrap(), "yes");
        assert_eq!(harness.xget_hits.load(Ordering::SeqCst), 0);
    }
    assert_eq!(
        harness.origin_hits.load(Ordering::SeqCst),
        sensitive_paths.len() + post_count
    );
    let history = serde_json::to_string(&harness.history.snapshot()).unwrap();
    assert!(!history.contains("synthetic"));
}
