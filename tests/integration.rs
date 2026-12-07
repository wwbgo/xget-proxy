use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use hyper::server::conn::http1;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use xget_proxy::ca::CertAuthority;
use xget_proxy::config::{ForwardProxyConfig, RoutingConfig, TransparentConfig, XgetConfig};
use xget_proxy::proxy_http::{bind_forward_proxy, serve_forward_proxy};
use xget_proxy::proxy_transparent::{bind_transparent_proxy, serve_transparent_proxy};
use xget_proxy::router::Router;
use xget_proxy::stats::ProxyStats;
use xget_proxy::upstream::UpstreamEngine;

/// Start a mock Xget upstream HTTP server that returns a configured status on its
/// first call, then echoes the received path, query, and body.
async fn start_mock_xget(first_status: Option<StatusCode>, tag: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = hits_clone.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = hits.clone();
                    async move {
                        let n = hits.fetch_add(1, Ordering::SeqCst);
                        let pq = req
                            .uri()
                            .path_and_query()
                            .map(|v| v.as_str().to_string())
                            .unwrap_or_default();
                        if let Some(status) = first_status.filter(|_| n == 0) {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(status)
                                    .header("retry-after", "1")
                                    .body(Full::new(Bytes::from("upstream retry fixture")))
                                    .unwrap(),
                            );
                        }
                        if pq.contains("redirect-test") {
                            let body = Full::new(Bytes::from("redirect"));
                            return Ok(Response::builder()
                                .status(StatusCode::FOUND)
                                .header("location", format!("http://{}/gh/org/repo/final", addr))
                                .body(body)
                                .unwrap());
                        }
                        let req_body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let payload = format!(
                            "tag={};pq={};body={}",
                            tag,
                            pq,
                            String::from_utf8_lossy(&req_body)
                        );
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/plain")
                            .body(Full::new(Bytes::from(payload)))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    (format!("http://{}", addr), hits)
}

#[tokio::test]
async fn anonymous_git_discovery_fails_over_on_http_408() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (timing_out, first_hits) = start_mock_xget(Some(StatusCode::REQUEST_TIMEOUT), "first").await;
    let (healthy, second_hits) = start_mock_xget(None, "second").await;
    let dir = std::env::temp_dir().join(format!("xget-408-{:032x}", rand::random::<u128>()));
    let ca = Arc::new(CertAuthority::generate_and_save(&dir).unwrap());
    let cfg = XgetConfig {
        nodes: vec![timing_out, healthy], min_interval_ms: 0, max_retries: 1,
        ..XgetConfig::default()
    };
    let router = Arc::new(Router::from_config(&RoutingConfig::default(), &cfg.nodes));
    let stats = Arc::new(ProxyStats::default());
    let engine = Arc::new(UpstreamEngine::new(cfg, router, stats.clone()).unwrap());
    let forward = ForwardProxyConfig { listen_addr: "127.0.0.1:0".into(), ..Default::default() };
    let (listener, state) = bind_forward_proxy(forward, engine, ca).await.unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", state.bound_addr)).unwrap())
        .timeout(std::time::Duration::from_secs(5)).build().unwrap();
    let (tx, rx) = watch::channel(false);
    let proxy = tokio::spawn(serve_forward_proxy(listener, state, rx));
    let response = client.get("http://github.com/org/repo.git/info/refs?service=git-upload-pack").send().await.unwrap();
    tx.send(true).unwrap();
    proxy.await.unwrap().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(first_hits.load(Ordering::SeqCst), 1);
    assert_eq!(second_hits.load(Ordering::SeqCst), 1);
    assert_eq!(stats.retries_total.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn mode_a_mitm_failover_429_and_mode_b_sni_transparent() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Node 1 returns 429 on first request; Node 2 succeeds immediately (tests failover + retry!)
    let (node1, hits1) = start_mock_xget(Some(StatusCode::TOO_MANY_REQUESTS), "node1").await;
    let (node2, hits2) = start_mock_xget(None, "node2").await;

    let temp_ca_dir = std::env::temp_dir().join(format!(
        "xget_proxy_e2e_ca_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_ca_dir);
    let ca = Arc::new(CertAuthority::generate_and_save(&temp_ca_dir).unwrap());
    let ca_pem = std::fs::read(ca.cert_path()).unwrap();
    let reqwest_ca = reqwest::Certificate::from_pem(&ca_pem).unwrap();

    let xget_cfg = XgetConfig {
        nodes: vec![node1.clone(), node2.clone()],
        max_concurrency: 2,
        min_interval_ms: 0,
        max_retries: 3,
        base_backoff_ms: 50,
        max_backoff_ms: 200,
        ..XgetConfig::default()
    };
    let router = Arc::new(Router::from_config(&RoutingConfig::default(), &xget_cfg.nodes));
    let stats = Arc::new(ProxyStats::default());
    let engine = Arc::new(UpstreamEngine::new(xget_cfg, router, stats.clone()).unwrap());

    let (tx, rx) = watch::channel(false);

    // Start Mode A on ephemeral port
    let fwd_cfg = ForwardProxyConfig {
        enabled: true,
        listen_addr: "127.0.0.1:0".into(),
        passthrough_proxy: None,
    };
    let (listener_a, state_a) = bind_forward_proxy(fwd_cfg, engine.clone(), ca.clone())
        .await
        .unwrap();
    let proxy_a_addr = state_a.bound_addr;
    let handle_a = tokio::spawn(serve_forward_proxy(listener_a, state_a, rx.clone()));

    // Use the platform's default loopback IP and an ephemeral HTTPS port.
    let trans_cfg = TransparentConfig {
        enabled: true,
        https_port: 0,
        http_port: 0,
        manage_hosts: false,
        ..TransparentConfig::default()
    };
    let listeners_b = bind_transparent_proxy(&trans_cfg).await.unwrap();
    let trans_https_addr = listeners_b.https_addr;
    let handle_b = tokio::spawn(serve_transparent_proxy(
        listeners_b,
        engine.clone(),
        ca.clone(),
        rx.clone(),
    ));

    // --- Test 1: Mode A local endpoints (/proxy.pac and /_xget/status) ---
    let direct_client = reqwest::Client::builder().no_proxy().build().unwrap();
    let pac = direct_client
        .get(format!("http://{}/proxy.pac", proxy_a_addr))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(pac.contains("\"github.com\": true"));
    assert!(pac.contains(&proxy_a_addr.to_string()));

    // --- Test 2: Mode A HTTPS MITM for github.com with POST body + 429 failover ---
    let client_a = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", proxy_a_addr)).unwrap())
        .add_root_certificate(reqwest_ca.clone())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let resp = client_a
        .post("https://github.com/xixu-me/xget.git/git-upload-pack")
        .header("content-type", "application/x-git-upload-pack-request")
        .body("0032want deadbeef")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = resp.text().await.unwrap();
    // Node 1 returned 429 on hit 0, so failover retried on Node 2 with preserved POST body!
    assert_eq!(
        text,
        "tag=node2;pq=/gh/xixu-me/xget.git/git-upload-pack;body=0032want deadbeef"
    );
    assert!(hits1.load(Ordering::SeqCst) >= 1);
    assert!(hits2.load(Ordering::SeqCst) >= 1);

    // --- Test 3: Mode A HTTPS MITM for raw.githubusercontent.com ---
    let resp_raw = client_a
        .get("https://raw.githubusercontent.com/xixu-me/xget/main/package.json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_raw.status(), StatusCode::OK);
    let raw_text = resp_raw.text().await.unwrap();
    assert!(raw_text.contains("pq=/gh/xixu-me/xget/raw/main/package.json"));

    // --- Test 4: Mode A Location reverse-rewriting ---
    let resp_redir = client_a
        .get("https://github.com/org/repo/redirect-test")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_redir.status(), StatusCode::FOUND);
    assert_eq!(
        resp_redir.headers().get("location").unwrap().to_str().unwrap(),
        "https://github.com/org/repo/final"
    );

    // --- Test 5: Mode B transparent SNI proxy (simulates hosts without proxy env) ---
    let client_b = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest_ca)
        .resolve("github.com", trans_https_addr)
        .resolve("raw.githubusercontent.com", trans_https_addr)
        .build()
        .unwrap();

    let resp_b1 = client_b
        .get(format!(
            "https://github.com:{}/xixu-me/xget/info/refs?service=git-upload-pack",
            trans_https_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b1.status(), StatusCode::OK);
    let b1_text = resp_b1.text().await.unwrap();
    assert!(b1_text.contains("pq=/gh/xixu-me/xget/info/refs?service=git-upload-pack"));

    let resp_b2 = client_b
        .get(format!(
            "https://raw.githubusercontent.com:{}/xixu-me/xget/main/README.md",
            trans_https_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b2.status(), StatusCode::OK);
    let b2_text = resp_b2.text().await.unwrap();
    assert!(b2_text.contains("pq=/gh/xixu-me/xget/raw/main/README.md"));

    // Shutdown cleanly
    let _ = tx.send(true);
    let _ = handle_a.await;
    let _ = handle_b.await;
    let _ = std::fs::remove_dir_all(&temp_ca_dir);
}

#[tokio::test]
async fn mode_a_passthrough_does_not_mitm_non_xget_hosts() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Create TWO separate CAs: one for the proxy, one for an independent "origin" HTTPS server
    let base = std::env::temp_dir().join(format!("xget_proxy_pt_{}", std::process::id()));
    let proxy_ca_dir = base.join("proxy_ca");
    let origin_ca_dir = base.join("origin_ca");
    let _ = std::fs::remove_dir_all(&base);

    let proxy_ca = Arc::new(CertAuthority::generate_and_save(&proxy_ca_dir).unwrap());
    let origin_ca = Arc::new(CertAuthority::generate_and_save(&origin_ca_dir).unwrap());

    // Start a real HTTPS origin server using origin_ca (for "127.0.0.1")
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_tls_cfg = origin_ca
        .build_connect_server_config("127.0.0.1".to_string())
        .unwrap();
    let origin_acceptor = tokio_rustls::TlsAcceptor::from(origin_tls_cfg);

    tokio::spawn(async move {
        if let Ok((stream, _)) = origin_listener.accept().await {
            if let Ok(tls) = origin_acceptor.accept(stream).await {
                let io = TokioIo::new(tls);
                let svc = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from("origin-direct-ok")))
                            .unwrap(),
                    )
                });
                let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new()).serve_connection(io, svc).await;
            }
        }
    });

    // Start Mode A proxy with default routing (127.0.0.1 is NOT in Xget routing table)
    let xget_cfg = XgetConfig::default();
    let router = Arc::new(Router::from_config(&RoutingConfig::default(), &xget_cfg.nodes));
    let stats = Arc::new(ProxyStats::default());
    let engine = Arc::new(UpstreamEngine::new(xget_cfg, router, stats.clone()).unwrap());
    let (tx, rx) = watch::channel(false);

    let fwd_cfg = ForwardProxyConfig {
        enabled: true,
        listen_addr: "127.0.0.1:0".into(),
        passthrough_proxy: None,
    };
    let (listener_a, state_a) = bind_forward_proxy(fwd_cfg, engine, proxy_ca).await.unwrap();
    let proxy_addr = state_a.bound_addr;
    let handle_a = tokio::spawn(serve_forward_proxy(listener_a, state_a, rx));

    // Client trusts ONLY origin_ca (NOT proxy_ca!) — if proxy tried to MITM, TLS MUST fail!
    let origin_ca_pem = std::fs::read(origin_ca.cert_path()).unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", proxy_addr)).unwrap())
        .add_root_certificate(reqwest::Certificate::from_pem(&origin_ca_pem).unwrap())
        .build()
        .unwrap();

    let resp = client
        .get(format!("https://{}/hello", origin_addr))
        .send()
        .await
        .expect("non-Xget host must pass through without proxy MITM");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "origin-direct-ok");
    assert_eq!(stats.snapshot().requests_passthrough, 1);
    assert_eq!(stats.snapshot().requests_xget, 0);

    let _ = tx.send(true);
    let _ = handle_a.await;
    let _ = std::fs::remove_dir_all(&base);
}
