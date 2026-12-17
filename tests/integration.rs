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

fn extract_ascii_urls(der: &[u8]) -> Vec<String> {
    let mut urls = Vec::new();
    let mut i = 0;
    while i + 2 < der.len() {
        // RFC 5280 GeneralName uniformResourceIdentifier [6] IMPLICIT IA5String (tag 0x86)
        if der[i] == 0x86 && der[i + 1] < 128 {
            let len = der[i + 1] as usize;
            if i + 2 + len <= der.len() {
                if let Ok(s) = std::str::from_utf8(&der[i + 2..i + 2 + len]) {
                    if s.starts_with("http://") && s.ends_with("/ca.crl") {
                        urls.push(s.to_string());
                        i += 2 + len;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    urls
}

async fn fetch_peer_leaf_der_via_mode_a(
    proxy_addr: std::net::SocketAddr,
    host: &str,
    ca_pem: &str,
) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 256];
    loop {
        let n = tcp.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(ca_pem)) {
        roots.add(cert.unwrap()).unwrap();
    }
    let cfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let server_name = rustls_pki_types::ServerName::try_from(host.to_string()).unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    tls.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec()
}

async fn fetch_peer_leaf_der_direct(
    https_addr: std::net::SocketAddr,
    host: &str,
    ca_pem: &str,
) -> Vec<u8> {
    let tcp = tokio::net::TcpStream::connect(https_addr).await.unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(ca_pem)) {
        roots.add(cert.unwrap()).unwrap();
    }
    let cfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let server_name = rustls_pki_types::ServerName::try_from(host.to_string()).unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    tls.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec()
}

#[tokio::test]
async fn mode_a_and_mode_b_serve_reachable_crl_and_embed_cdp() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (mock_xget, _) = start_mock_xget(None, "crl-check").await;
    let dir = std::env::temp_dir().join(format!("xget-crl-e2e-{:032x}", rand::random::<u128>()));
    let ca = Arc::new(CertAuthority::generate_and_save(&dir).unwrap());
    let xget_cfg = XgetConfig {
        nodes: vec![mock_xget],
        min_interval_ms: 0,
        ..XgetConfig::default()
    };
    let router = Arc::new(Router::from_config(&RoutingConfig::default(), &xget_cfg.nodes));
    let engine = Arc::new(UpstreamEngine::new(xget_cfg, router, Arc::new(ProxyStats::default())).unwrap());
    let (tx, rx) = watch::channel(false);

    // Mode A
    let (listener_a, state_a) = bind_forward_proxy(
        ForwardProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        engine.clone(),
        ca.clone(),
    )
    .await
    .unwrap();
    let proxy_a_addr = state_a.bound_addr;
    let handle_a = tokio::spawn(serve_forward_proxy(listener_a, state_a, rx.clone()));

    let direct = reqwest::Client::builder().no_proxy().build().unwrap();
    let expected_crl = ca.crl_der().unwrap();

    // Origin-form GET & HEAD on Mode A /ca.crl
    let get_resp = direct
        .get(format!("http://{proxy_a_addr}/ca.crl"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp.headers().get("content-type").unwrap().to_str().unwrap(),
        "application/pkix-crl"
    );
    assert_eq!(get_resp.bytes().await.unwrap(), expected_crl);

    let head_resp = direct
        .head(format!("http://{proxy_a_addr}/ca.crl"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp.headers().get("content-length").unwrap().to_str().unwrap(),
        expected_crl.len().to_string()
    );

    // Non-GET/HEAD on /ca.crl must return 405 Method Not Allowed with Allow header
    let post_resp = direct
        .post(format!("http://{proxy_a_addr}/ca.crl"))
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        post_resp.headers().get("allow").unwrap().to_str().unwrap(),
        "GET, HEAD"
    );

    // Proxy-form GET http://<proxy_a_addr>/ca.crl sent through Mode A itself must not loop
    let via_proxy = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{proxy_a_addr}")).unwrap())
        .build()
        .unwrap();
    let proxied_crl = via_proxy
        .get(format!("http://{proxy_a_addr}/ca.crl"))
        .send()
        .await
        .unwrap();
    assert_eq!(proxied_crl.status(), StatusCode::OK);
    assert_eq!(proxied_crl.bytes().await.unwrap(), expected_crl);

    // Mode A leaf cert embeds http://<proxy_a_addr>/ca.crl
    let mode_a_leaf = fetch_peer_leaf_der_via_mode_a(proxy_a_addr, "github.com", ca.ca_cert_pem()).await;
    let mode_a_cdps = extract_ascii_urls(&mode_a_leaf);
    assert_eq!(mode_a_cdps, vec![format!("http://{proxy_a_addr}/ca.crl")]);

    // Mode B with its own HTTP listener: serves /ca.crl for loopback Host, forwards github.com/ca.crl
    let https_b1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_b1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_b1_addr = https_b1.local_addr().unwrap();
    let http_b1_addr = http_b1.local_addr().unwrap();
    let handle_b1 = tokio::spawn(serve_transparent_proxy(
        xget_proxy::proxy_transparent::TransparentListeners {
            https_listener: https_b1,
            https_addr: https_b1_addr,
            http_listener: Some(http_b1),
            http_addr: Some(http_b1_addr),
        },
        engine.clone(),
        ca.clone(),
        rx.clone(),
    ));

    let b1_crl = direct
        .get(format!("http://{http_b1_addr}/ca.crl"))
        .send()
        .await
        .unwrap();
    assert_eq!(b1_crl.status(), StatusCode::OK);
    assert_eq!(b1_crl.bytes().await.unwrap(), expected_crl);

    // github.com/ca.crl on Mode B HTTP must still be proxied to Xget, not hijacked
    let gh_crl = direct
        .get(format!("http://{http_b1_addr}/ca.crl"))
        .header("host", "github.com")
        .send()
        .await
        .unwrap();
    assert_eq!(gh_crl.status(), StatusCode::OK);
    assert!(gh_crl.text().await.unwrap().contains("pq=/gh/ca.crl"));

    let b1_leaf = fetch_peer_leaf_der_direct(https_b1_addr, "github.com", ca.ca_cert_pem()).await;
    assert_eq!(extract_ascii_urls(&b1_leaf), vec![format!("http://{http_b1_addr}/ca.crl")]);

    // Mode B with NO HTTP listener (http_port = 0) and NO Mode A CRL URL:
    // must bind fallback ephemeral loopback CRL listener and embed its reachable URL
    let listeners_b2 = bind_transparent_proxy(&TransparentConfig {
        enabled: true,
        https_port: 0,
        http_port: 0,
        manage_hosts: false,
        ..TransparentConfig::default()
    })
    .await
    .unwrap();
    let https_b2_addr = listeners_b2.https_addr;
    let handle_b2 = tokio::spawn(serve_transparent_proxy(
        listeners_b2,
        engine.clone(),
        ca.clone(),
        rx.clone(),
    ));

    let b2_leaf = fetch_peer_leaf_der_direct(https_b2_addr, "github.com", ca.ca_cert_pem()).await;
    let b2_cdps = extract_ascii_urls(&b2_leaf);
    assert_eq!(b2_cdps.len(), 1, "Mode B HTTPS-only must embed a fallback loopback CDP URL");
    let fallback_crl = direct.get(&b2_cdps[0]).send().await.unwrap();
    assert_eq!(fallback_crl.status(), StatusCode::OK);
    assert_eq!(
        fallback_crl.headers().get("content-type").unwrap().to_str().unwrap(),
        "application/pkix-crl"
    );
    assert_eq!(fallback_crl.bytes().await.unwrap(), expected_crl);

    // Mode A + Mode B combined with Mode B http_port = 0:
    // Mode B must reuse Mode A's /ca.crl URL rather than binding a redundant fallback listener.
    let listeners_b3 = bind_transparent_proxy(&TransparentConfig {
        enabled: true,
        https_port: 0,
        http_port: 0,
        manage_hosts: false,
        ..TransparentConfig::default()
    })
    .await
    .unwrap();
    let https_b3_addr = listeners_b3.https_addr;
    let mode_a_crl_url = xget_proxy::ca::crl_url_for_addr(proxy_a_addr);
    let handle_b3 = tokio::spawn(xget_proxy::proxy_transparent::serve_transparent_proxy_with_crl(
        listeners_b3,
        engine,
        ca.clone(),
        vec![mode_a_crl_url.clone()],
        rx,
    ));

    let b3_leaf = fetch_peer_leaf_der_direct(https_b3_addr, "github.com", ca.ca_cert_pem()).await;
    assert_eq!(extract_ascii_urls(&b3_leaf), vec![mode_a_crl_url.clone()]);
    let combined_crl = direct.get(&mode_a_crl_url).send().await.unwrap();
    assert_eq!(combined_crl.status(), StatusCode::OK);
    assert_eq!(combined_crl.bytes().await.unwrap(), expected_crl);

    let _ = tx.send(true);
    handle_a.await.unwrap().unwrap();
    handle_b1.await.unwrap().unwrap();
    handle_b2.await.unwrap().unwrap();
    handle_b3.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stalled_tls_handshake_and_passthrough_proxy_time_out_cleanly() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!(
        "xget-timeout-e2e-{:032x}",
        rand::random::<u128>()
    ));
    let ca = Arc::new(CertAuthority::generate_and_save(&dir).unwrap());

    // A blackhole passthrough proxy that accepts TCP connections and never replies.
    let blackhole_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole_listener.local_addr().unwrap();
    let blackhole_task = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((sock, _)) = blackhole_listener.accept().await {
            sockets.push(sock);
        }
    });

    let xget_cfg = XgetConfig {
        nodes: vec!["http://127.0.0.1:1".into()],
        connect_timeout_secs: 1,
        request_timeout_secs: 2,
        min_interval_ms: 0,
        ..XgetConfig::default()
    };
    let router = Arc::new(Router::from_config(&RoutingConfig::default(), &xget_cfg.nodes));
    let engine = Arc::new(UpstreamEngine::new(xget_cfg, router, Arc::new(ProxyStats::default())).unwrap());
    let (tx, rx) = watch::channel(false);

    let (listener_a, state_a) = bind_forward_proxy(
        ForwardProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            passthrough_proxy: Some(format!("http://{blackhole_addr}")),
            ..Default::default()
        },
        engine.clone(),
        ca.clone(),
    )
    .await
    .unwrap();
    let proxy_a_addr = state_a.bound_addr;
    let handle_a = tokio::spawn(serve_forward_proxy(listener_a, state_a, rx));

    // 1. Stalled MITM TLS handshake (never sends ClientHello) must close within ~1-3s.
    let mut mitm_tcp = tokio::net::TcpStream::connect(proxy_a_addr).await.unwrap();
    mitm_tcp
        .write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = [0u8; 128];
    let n = mitm_tcp.read(&mut head).await.unwrap();
    assert!(std::str::from_utf8(&head[..n]).unwrap().contains("200"));
    let mut eof_buf = [0u8; 16];
    let mitm_eof = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        mitm_tcp.read(&mut eof_buf),
    )
    .await
    .expect("stalled TLS handshake should time out instead of hanging")
    .unwrap();
    assert_eq!(mitm_eof, 0);

    // 2. Passthrough CONNECT through a blackhole proxy must time out instead of hanging.
    let mut pass_tcp = tokio::net::TcpStream::connect(proxy_a_addr).await.unwrap();
    pass_tcp
        .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await
        .unwrap();
    let n = pass_tcp.read(&mut head).await.unwrap();
    assert!(std::str::from_utf8(&head[..n]).unwrap().contains("200"));
    let pass_eof = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        pass_tcp.read(&mut eof_buf),
    )
    .await
    .expect("blackhole passthrough CONNECT should time out instead of hanging")
    .unwrap();
    assert_eq!(pass_eof, 0);

    let history = engine.history.snapshot();
    assert!(
        history
            .iter()
            .any(|e| e.host == "github.com" && e.error.as_deref() == Some("TLS 握手超时")),
        "expected TLS timeout entry in history, got: {history:?}"
    );
    assert!(
        history
            .iter()
            .any(|e| e.host == "example.com" && e.error.as_deref() == Some("无法连接上游")),
        "expected upstream connect timeout entry in history, got: {history:?}"
    );

    let _ = tx.send(true);
    handle_a.await.unwrap().unwrap();
    blackhole_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
