use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use xget_proxy::config::Config;
use xget_proxy::controller::{ProxyController, ProxyRunState};
use xget_proxy::gui::{render_icon_rgba, IconState};
use xget_proxy::ui_server;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("xget-proxy-test-{}-{}", tag, nanos));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn tray_icon_rgba_renders_distinct_status_badges() {
    let (run_rgba, w1, h1) = render_icon_rgba(IconState::Running);
    let (stop_rgba, w2, h2) = render_icon_rgba(IconState::Stopped);
    let (err_rgba, w3, h3) = render_icon_rgba(IconState::Error);

    assert_eq!((w1, h1), (32, 32));
    assert_eq!((w2, h2), (32, 32));
    assert_eq!((w3, h3), (32, 32));
    assert_eq!(run_rgba.len(), 32 * 32 * 4);
    assert_eq!(stop_rgba.len(), 32 * 32 * 4);
    assert_eq!(err_rgba.len(), 32 * 32 * 4);

    // Bottom-right badge dot center pixel should differ across all three states
    let idx = ((25 * 32 + 25) * 4) as usize;
    let run_px = &run_rgba[idx..idx + 4];
    let stop_px = &stop_rgba[idx..idx + 4];
    let err_px = &err_rgba[idx..idx + 4];

    assert_eq!(run_px[3], 255);
    assert_ne!(run_px, stop_px);
    assert_ne!(run_px, err_px);
    assert_ne!(stop_px, err_px);
    // Green channel dominates in Running, Red channel dominates in Error
    assert!(run_px[1] > run_px[0]);
    assert!(err_px[0] > err_px[1]);
}

async fn get_json(client: &reqwest::Client, url: &str, token: &str) -> Value {
    let text = client
        .get(url)
        .header("x-xget-token", token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("invalid JSON from {}: {} -> {}", url, e, text))
}

async fn post_json(client: &reqwest::Client, url: &str, token: &str, body: Value) -> Value {
    let text = client
        .post(url)
        .header("x-xget-token", token)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("invalid JSON from {}: {} -> {}", url, e, text))
}

struct UiFixture {
    ui: ui_server::UiServerHandle,
    client: reqwest::Client,
    stop: watch::Sender<bool>,
    dir: std::path::PathBuf,
}

impl UiFixture {
    async fn new(tag: &str) -> Self {
        let dir = temp_dir(tag);
        let mut cfg = Config::default();
        cfg.ca.dir = Some(dir.join("ca"));
        cfg.transparent.enabled = false;
        let controller = ProxyController::new(cfg, Some(dir.join("config.toml"))).unwrap();
        let (stop, rx) = watch::channel(false);
        let ui = ui_server::start_ui_server(controller, rx).await.unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        Self {
            ui,
            client,
            stop,
            dir,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.ui.addr, path)
    }
}

impl Drop for UiFixture {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn all_api_methods_require_the_desktop_session() {
    let f = UiFixture::new("ui-auth").await;
    for method in [
        reqwest::Method::GET,
        reqwest::Method::HEAD,
        reqwest::Method::OPTIONS,
        reqwest::Method::DELETE,
        reqwest::Method::POST,
    ] {
        for path in ["/api/state", "/api/unknown", "/api"] {
            let res = f
                .client
                .request(method.clone(), f.url(path))
                .send()
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                reqwest::StatusCode::FORBIDDEN,
                "{method} {path}"
            );
        }
    }
    for token in ["", "invalid"] {
        let res = f
            .client
            .get(f.url("/api/state"))
            .header("x-xget-token", token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN);
    }
    let res = f
        .client
        .get(f.url("/api/state"))
        .header("x-xget-token", &f.ui.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let text = res.text().await.unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["status"],
        "stopped"
    );
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["last_proxy_enabled"], false);
}

#[tokio::test]
async fn ui_requires_exact_host_authority_and_optional_origin() {
    let f = UiFixture::new("ui-authority").await;
    for path in ["/", "/api/state"] {
        for host in ["localhost", "127.0.0.1", "invalid.local:1234"] {
            let res = f
                .client
                .get(f.url(path))
                .header("host", host)
                .header("x-xget-token", &f.ui.token)
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN, "Host: {host}");
        }
        for origin in [
            "null".to_owned(),
            "http://localhost".to_owned(),
            format!("http://{}/", f.ui.addr),
            format!("https://{}", f.ui.addr),
            "http://127.0.0.1:1".to_owned(),
        ] {
            let res = f
                .client
                .get(f.url(path))
                .header("origin", &origin)
                .header("x-xget-token", &f.ui.token)
                .send()
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                reqwest::StatusCode::FORBIDDEN,
                "Origin: {origin}"
            );
        }
    }
    let res = f
        .client
        .post(f.url("/api/rewrite"))
        .header("origin", format!("http://{}", f.ui.addr))
        .header("x-xget-token", &f.ui.token)
        .body(r#"{"url":"https://github.com/xixu-me/xget"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);

    // HTTP parsing boundaries: no missing/duplicate authority or ambiguous credentials.
    let host = f.ui.addr.to_string();
    for (target, headers, expected) in [
        ("/api/state".to_owned(), String::new(), 403),
        (
            "/api/state".to_owned(),
            format!("Host: {host}\r\nHost: {host}\r\n"),
            403,
        ),
        (
            "http://invalid.local/api/state".to_owned(),
            format!("Host: {host}\r\n"),
            403,
        ),
        (
            format!("http://{host}/api/state"),
            format!("Host: {host}\r\n"),
            200,
        ),
        (
            "/api/state".to_owned(),
            format!("Host: {host}\r\nOrigin: http://{host}\r\nOrigin: http://{host}\r\n"),
            403,
        ),
        (
            "/api/state".to_owned(),
            format!("Host: {host}\r\nX-Xget-Token: {}\r\n", f.ui.token),
            403,
        ),
    ] {
        let request = format!(
            "GET {target} HTTP/1.1\r\n{headers}X-Xget-Token: {}\r\nConnection: close\r\n\r\n",
            f.ui.token
        );
        let response = raw_ui_request(f.ui.addr, request).await;
        assert_eq!(
            response.split_whitespace().nth(1).unwrap(),
            expected.to_string(),
            "target {target}"
        );
    }
}

async fn raw_ui_request(addr: std::net::SocketAddr, request: String) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    })
    .await
    .expect("local UI request must complete within a bound")
}

#[tokio::test]
async fn ui_bounds_known_length_and_streamed_request_bodies() {
    let f = UiFixture::new("ui-body-limit").await;
    let body = " ".repeat(64 * 1024 + 1);
    let res = f
        .client
        .post(f.url("/api/rewrite"))
        .header("x-xget-token", &f.ui.token)
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    let request = format!("POST /api/rewrite HTTP/1.1\r\nHost: {}\r\nX-Xget-Token: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n", f.ui.addr, f.ui.token, body.len(), body);
    let response = raw_ui_request(f.ui.addr, request).await;
    assert_eq!(response.split_whitespace().nth(1).unwrap(), "413");
    let res = f
        .client
        .post(f.url("/api/rewrite"))
        .header("x-xget-token", &f.ui.token)
        .body(r#"{"url":"https://github.com/xixu-me/xget"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
}

#[tokio::test]
async fn ui_bounds_incomplete_body_read_time() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let f = UiFixture::new("ui-body-timeout").await;
    let mut stream = tokio::net::TcpStream::connect(f.ui.addr).await.unwrap();
    let request = format!("POST /api/rewrite HTTP/1.1\r\nHost: {}\r\nX-Xget-Token: {}\r\nContent-Length: 1\r\nConnection: close\r\n\r\n", f.ui.addr, f.ui.token);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(8),
        stream.read_to_string(&mut response),
    )
    .await
    .expect("incomplete UI body must time out")
    .unwrap();
    assert_eq!(response.split_whitespace().nth(1).unwrap(), "408");
}

#[test]
fn gui_ca_routes_are_current_user_only() {
    // Source-level guard avoids invoking an unsafe pre-fix CA operation during RED.
    let source = include_str!("../src/ui_server.rs");
    assert!(!source.contains("ctrl.install_ca(parsed.machine)"));
    assert!(!source.contains("ctrl.uninstall_ca(parsed.machine)"));
    assert!(source.contains("ctrl.install_ca(false)"));
    assert!(source.contains("ctrl.uninstall_ca(false)"));
}

#[tokio::test]
async fn ui_rejects_machine_ca_and_malformed_ca_requests_without_side_effects() {
    let f = UiFixture::new("ui-ca-rejection").await;
    for path in ["/api/ca/install", "/api/ca/uninstall"] {
        for (body, status) in [
            (r#"{"machine":true}"#, reqwest::StatusCode::FORBIDDEN),
            ("", reqwest::StatusCode::BAD_REQUEST),
            ("not-json", reqwest::StatusCode::BAD_REQUEST),
            (r#"{"machine":"false"}"#, reqwest::StatusCode::BAD_REQUEST),
            (r#"{"unexpected":true}"#, reqwest::StatusCode::BAD_REQUEST),
        ] {
            let res = f
                .client
                .post(f.url(path))
                .header("x-xget-token", &f.ui.token)
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), status);
        }
    }
}

#[test]
fn webview_bootstrap_requires_top_frame_and_navigation_guards() {
    let gui = include_str!("../src/gui.rs");
    let server = include_str!("../src/ui_server.rs");
    let html = include_str!("../src/ui.html");
    assert!(gui.contains(".with_initialization_script("));
    assert!(gui.contains(".with_navigation_handler("));
    assert!(gui.contains(".with_new_window_req_handler("));
    assert!(gui.contains("wry::NewWindowResponse::Deny"));
    assert!(server.contains("window.top !== window.self"));
    assert!(server.contains("window.location.href !=="));
    assert!(html.contains("window.__xgetApiFetch(path"));
    assert!(html.contains("<details class=\"advanced\">"));
    assert!(html.contains("<h2>代理设置</h2>"));
    assert!(html.contains("<summary>加速范围 <span id=\"platCount\">"));
    assert!(html.contains("aria-controls=\"tab-stats\""));
    assert!(html.contains("aria-controls=\"tab-logs\""));
    assert!(html.contains("aria-controls=\"tab-settings\""));
    assert!(html.contains("关闭窗口会继续在托盘运行"));
    assert!(html.contains("id=\"btnRestartProxy\" style=\"display:none\""));
    assert!(!html.contains("Mode A 监听地址 (HTTP/HTTPS 代理)"));
    assert!(!html.contains("X-Xget-Token"));
}

#[test]
fn webview_navigation_and_secret_encoding_are_exact() {
    let h = ui_server::UiServerHandle {
        addr: "127.0.0.1:12345".parse().unwrap(),
        token: "synthetic-test-secret-\"\\\n".to_owned(),
    };
    for url in [
        "http://127.0.0.1:12345/",
        "http://127.0.0.1:12345/index.html",
    ] {
        assert!(h.allows_navigation(url));
    }
    for url in [
        "http://127.0.0.1:12345.invalid/",
        "http://127.0.0.1:12345@invalid.local/",
        "http://127.0.0.1:12346/",
        "https://127.0.0.1:12345/",
        "http://localhost:12345/",
        "http://127.0.0.1:12345/api/state",
        "http://127.0.0.1:12345/?query=1",
        "http://127.0.0.1:12345/#fragment",
        "about:blank",
        "data:text/html,test",
    ] {
        assert!(!h.allows_navigation(url));
    }
    let script = h.initialization_script();
    assert!(script.contains(&format!(
        "const token = {};",
        serde_json::to_string(&h.token).unwrap()
    )));
    assert!(!script.contains(&h.token));
    assert!(script.contains("redirect: 'error'"));
    assert!(script.contains("url.origin !== origin"));
}

#[tokio::test]
async fn ui_documents_deny_framing_and_api_responses_disable_caching() {
    let f = UiFixture::new("ui-headers").await;
    for path in ["/", "/index.html", "/api/state"] {
        let res = f
            .client
            .get(f.url(path))
            .header("x-xget-token", &f.ui.token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        assert_eq!(res.headers()["cache-control"], "no-store");
        assert_eq!(res.headers()["x-frame-options"], "DENY");
        assert_eq!(res.headers()["x-content-type-options"], "nosniff");
        assert!(res.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        assert!(!res.text().await.unwrap().contains(&f.ui.token));
    }
}

#[test]
fn webview_bootstrap_javascript_runtime_guards() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    // Node is a development-only JavaScript runner; no app/runtime dependency.
    let mut child = match Command::new("node")
        .arg("--input-type=commonjs")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("JavaScript runtime regression skipped: Node.js not installed");
            return;
        }
        Err(e) => panic!("cannot start JavaScript regression runner: {e}"),
    };
    let h = ui_server::UiServerHandle {
        addr: "127.0.0.1:12345".parse().unwrap(),
        token: "synthetic-test-session".to_owned(),
    };
    let harness = r#"
const assert = require('node:assert/strict');
const vm = require('node:vm');
function initialize(href, topFrame) {
  const calls = [];
  const win = { location: new URL(href), fetch: (...args) => { calls.push(args); return Promise.resolve({}); } };
  win.self = win;
  win.top = topFrame ? win : {};
  vm.runInNewContext(script, { window: win, URL, Headers });
  return { win, calls };
}
for (const href of ['http://127.0.0.1:12345/', 'http://127.0.0.1:12345/index.html']) {
  const { win, calls } = initialize(href, true);
  assert.equal(typeof win.__xgetApiFetch, 'function');
  for (const method of ['GET', 'POST']) {
    win.__xgetApiFetch('/api/state', { method, redirect: 'follow', headers: { 'X-Xget-Token': 'ignored' } });
    const [url, options] = calls.at(-1);
    assert.equal(url, 'http://127.0.0.1:12345/api/state');
    assert.equal(options.headers.get('X-Xget-Token'), 'synthetic-test-session');
    assert.equal(options.method, method);
    assert.equal(options.redirect, 'error');
    assert.equal(options.credentials, 'omit');
  }
  for (const path of ['/', '/api/../', '/api/../../index.html', 'https://invalid.local/api/state', '//invalid.local/api/state']) {
    assert.throws(() => win.__xgetApiFetch(path));
  }
  assert.equal(calls.length, 2);
  assert.equal(Object.getOwnPropertyDescriptor(win, '__xgetApiFetch').writable, false);
  assert.equal(Object.values(win).includes('synthetic-test-session'), false);
}
for (const href of ['http://127.0.0.1:12345/', 'http://127.0.0.1:12345/index.html',
  'http://127.0.0.1:12346/', 'http://localhost:12345/', 'https://127.0.0.1:12345/',
  'http://127.0.0.1:12345/api/state', 'http://127.0.0.1:12345/?query=1', 'about:blank']) {
  for (const topFrame of [false, true]) {
    if (topFrame && ['http://127.0.0.1:12345/', 'http://127.0.0.1:12345/index.html'].includes(href)) continue;
    const { win, calls } = initialize(href, topFrame);
    assert.equal(win.__xgetApiFetch, undefined);
    assert.equal(calls.length, 0);
  }
}
console.log('bootstrap runtime guards: PASS');
"#;
    let input = format!(
        "const script = {};\n{}",
        serde_json::to_string(&h.initialization_script()).unwrap(),
        harness
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("bootstrap runtime guards: PASS"));
}

#[tokio::test]
async fn desktop_ui_server_and_controller_lifecycle() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = temp_dir("gui-api");
    let cfg_path = dir.join("xget-proxy.toml");

    let mut cfg = Config::default();
    cfg.ca.dir = Some(dir.join("ca"));
    cfg.proxy.listen_addr = "127.0.0.1:0".to_string();
    cfg.transparent.enabled = false;

    let controller = ProxyController::new(cfg, Some(cfg_path.clone())).unwrap();
    let (ui_stop_tx, ui_stop_rx) = watch::channel(false);
    let ui = ui_server::start_ui_server(controller.clone(), ui_stop_rx)
        .await
        .unwrap();

    controller.start().await.unwrap();
    assert_eq!(controller.status(), ProxyRunState::Running);

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{}", ui.addr);

    // 1. The unauthenticated document must never disclose the desktop session secret.
    let html = client
        .get(format!("{}/", base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !html.contains(&ui.token),
        "HTTP HTML must not contain the bearer"
    );
    assert!(!html.contains("__XGET_TOKEN__"));
    assert!(!html.contains("meta[name=\"xget-token\"]"));

    // 2. GET /api/state returns running snapshot with mode_a_addr and pac_url
    let snap = get_json(&client, &format!("{}/api/state", base), &ui.token).await;
    assert_eq!(snap["status"], "running");
    let mode_a_addr = snap["mode_a_addr"].as_str().unwrap().to_string();
    let pac_url = snap["pac_url"].as_str().unwrap().to_string();
    assert_eq!(pac_url, format!("http://{}/proxy.pac", mode_a_addr));
    assert!(!snap["platforms"].as_array().unwrap().is_empty());
    assert!(snap["history"].is_array());
    assert_eq!(snap["last_proxy_enabled"], true);

    // 3. Proxy's /proxy.pac serves valid PAC script pointing to bound address
    let pac = client
        .get(&pac_url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(pac.contains("FindProxyForURL"));
    assert!(pac.contains(&mode_a_addr));

    // 4. POST without token is rejected with 403 Forbidden
    let unauth = client
        .post(format!("{}/api/proxy/stop", base))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::FORBIDDEN);

    // 5. POST /api/rewrite previews Xget URL mapping
    let rewrite = post_json(
        &client,
        &format!("{}/api/rewrite", base),
        &ui.token,
        serde_json::json!({ "url": "https://github.com/xixu-me/xget" }),
    )
    .await;
    assert_eq!(rewrite["matched"], true);
    assert_eq!(rewrite["platform_key"], "gh");
    assert!(rewrite["target_url"]
        .as_str()
        .unwrap()
        .ends_with("/gh/xixu-me/xget"));

    // 6. POST /api/proxy/stop and /api/proxy/start toggle state
    let stopped = post_json(
        &client,
        &format!("{}/api/proxy/stop", base),
        &ui.token,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(stopped["ok"], true);
    assert_eq!(stopped["state"]["status"], "stopped");

    let started = post_json(
        &client,
        &format!("{}/api/proxy/start", base),
        &ui.token,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(started["ok"], true);
    assert_eq!(started["state"]["status"], "running");

    // 7. POST /api/config saves to disk and restarts proxy
    let mut new_cfg = controller.config();
    new_cfg.xget.max_concurrency = 6;
    let updated = post_json(
        &client,
        &format!("{}/api/config", base),
        &ui.token,
        serde_json::json!({ "config": new_cfg, "restart": true }),
    )
    .await;
    assert_eq!(updated["ok"], true);
    assert_eq!(updated["state"]["status"], "running");
    assert_eq!(updated["state"]["config"]["xget"]["max_concurrency"], 6);
    assert!(cfg_path.exists());
    let saved_toml = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(saved_toml.contains("max_concurrency = 6"));

    let cleared = post_json(
        &client,
        &format!("{}/api/history/clear", base),
        &ui.token,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(cleared["ok"], true);
    assert!(cleared["state"]["history"].as_array().unwrap().is_empty());

    // Clean shutdown
    let _ = ui_stop_tx.send(true);
    controller.shutdown_all().await.unwrap();
    assert_eq!(controller.status(), ProxyRunState::Stopped);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tls_setup_hints_preserve_certificate_revocation_checks() {
    let hints = xget_proxy::ca::format_client_setup_hints(
        std::path::Path::new("fixture-ca.crt"),
        "127.0.0.1:17890",
    );
    let readme = include_str!("../README.md");
    for surface in [hints.as_str(), readme, include_str!("../src/ui.html")] {
        assert!(!surface.contains("schannelCheckRevoke false"));
        assert!(!surface.contains("ssl-no-revoke"));
    }
    if cfg!(windows) {
        assert!(hints.contains("--ssl-revoke-best-effort"));
    } else {
        assert!(hints.contains("export HTTPS_PROXY="));
        assert!(!hints.contains("schannel"));
    }
    assert!(readme.contains("--ssl-revoke-best-effort"));
}
