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
use xget_proxy::router::Router;
use xget_proxy::stats::ProxyStats;
use xget_proxy::upstream::UpstreamEngine;

struct Harness {
    proxy: String,
    hits: Arc<AtomicUsize>,
    history: Arc<xget_proxy::history::HistoryStore>,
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
        let hits = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        let mut nodes = Vec::new();
        for _ in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            nodes.push(format!("http://{}", listener.local_addr().unwrap()));
            let hits = hits.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let hits = hits.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let hits = hits.clone();
                            async move {
                                hits.fetch_add(1, Ordering::SeqCst);
                                let path = req.uri().to_string();
                                let protocol = req.headers().get("git-protocol").cloned();
                                let browser_metadata_leaked = ["sec-fetch-mode", "sec-ch-ua", "referer"]
                                    .iter().any(|name| req.headers().contains_key(*name));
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
                                    .header("x-test-browser-metadata", if browser_metadata_leaked { "leaked" } else { "absent" });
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
        let engine =
            Arc::new(UpstreamEngine::new(cfg, router, Arc::new(ProxyStats::default())).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let direct_base = engine.node_urls()[0].clone();
        let history = engine.history.clone();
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
                            Ok::<_, Infallible>(
                                engine.handle_intercepted(req, "github.com", "https").await,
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
        Self { proxy, hits, history, tasks }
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
    let response = harness.client().get(format!("{}/org/repo/releases/download/v1/App.dmg", harness.proxy))
        .header("sec-fetch-mode", "navigate")
        .header("sec-ch-ua", "synthetic-browser")
        .header("referer", "https://example.test/?token=fixture")
        .send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-test-browser-metadata"], "absent");
    assert_eq!(harness.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn policy_log_explains_the_block_without_recording_credentials() {
    let harness = Harness::start(StatusCode::OK).await;
    let response = harness.client().get(format!("{}/org/repo/releases/download/v1/App.dmg", harness.proxy))
        .header("cookie", "synthetic-private-value")
        .send().await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let history = serde_json::to_string(&harness.history.snapshot()).unwrap();
    assert!(history.contains("凭据请求头"), "{history}");
    assert!(!history.contains("synthetic-private-value"));
    assert_eq!(harness.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn matched_credentials_are_rejected_before_any_node_dispatch() {
    let harness = Harness::start(StatusCode::OK).await;
    let client = harness.client();
    for name in [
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
    ] {
        let response = client
            .get(format!(
                "{}/org/repo.git/info/refs?service=git-upload-pack",
                harness.proxy
            ))
            .header(name, "synthetic-not-a-real-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "header: {name}");
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        assert!(response.headers().get("www-authenticate").is_none());
        let body = response.text().await.unwrap();
        assert!(
            body.contains("credential") && body.contains("Xget"),
            "{body}"
        );
        assert!(!body.contains("synthetic-not-a-real-secret"));
        assert_eq!(harness.hits.load(Ordering::SeqCst), 0, "header: {name}");
    }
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
    assert_eq!(harness.hits.load(Ordering::SeqCst), 1);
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
        assert_eq!(harness.hits.load(Ordering::SeqCst), 1);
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
    assert_eq!(harness.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn raw_request_credentials_and_chunked_non_git_bodies_are_rejected() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let harness = Harness::start(StatusCode::OK).await;
    let addr = harness.proxy.strip_prefix("http://").unwrap();
    for request in [
        "GET http://synthetic:unused@github.com/org/repo HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n",
        "GET /org/repo HTTP/1.1\r\nHost: github.com\r\nCookie:\r\nConnection: close\r\n\r\n",
        "GET /org/repo HTTP/1.1\r\nHost: github.com\r\nAuthorization: synthetic\r\nConnection: close, authorization\r\n\r\n",
        "POST /org/repo.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nAuthorization: synthetic\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n",
        "POST /org/repo HTTP/1.1\r\nHost: github.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\nsynthetic\r\n0\r\n\r\n",
    ] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_to_string(&mut response)).await.unwrap().unwrap();
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert_eq!(harness.hits.load(Ordering::SeqCst), 0);
    }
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
    assert_eq!(harness.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http2_download_bodies_without_length_are_never_dispatched() {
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
        assert_eq!(harness.hits.load(Ordering::SeqCst), 0);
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
    assert_eq!(harness.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn sensitive_urls_and_authentication_bodies_are_rejected_locally() {
    let harness = Harness::start(StatusCode::OK).await;
    let client = harness.client();
    for path in [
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
    ] {
        let response = client
            .get(format!("{}{path}", harness.proxy))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "path: {path}");
        assert_eq!(harness.hits.load(Ordering::SeqCst), 0, "path: {path}");
    }
    for (method, path, content_type) in [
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
    ] {
        let response = client
            .request(method, format!("{}{path}", harness.proxy))
            .header("content-type", content_type)
            .body("synthetic-not-a-real-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "path: {path}, type: {content_type}"
        );
        assert_eq!(harness.hits.load(Ordering::SeqCst), 0);
    }
}
