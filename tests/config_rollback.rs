use std::path::PathBuf;
use tokio::net::TcpListener;
use xget_proxy::{config::Config, controller::ProxyController};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

#[tokio::test]
async fn occupied_replacement_port_preserves_saved_config_and_listener() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = fixture();
    let path = dir.0.join("proxy.toml");
    let mut config = Config::default();
    config.ca.dir = Some(dir.0.join("ca"));
    config.proxy.listen_addr = "127.0.0.1:0".into();
    let controller = ProxyController::new(config.clone(), Some(path.clone())).unwrap();
    controller.start().await.unwrap();
    let original_bytes = std::fs::read(&path).unwrap();
    let original_addr = controller.snapshot().mode_a_addr.unwrap();
    let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.proxy.listen_addr = blocker.local_addr().unwrap().to_string();
    assert!(controller.update_config(config, true, true).await.is_err());
    assert!(std::fs::read(&path).unwrap() == original_bytes, "must retain the last working config");
    assert!(controller.is_running());
    assert_eq!(controller.snapshot().mode_a_addr.as_deref(), Some(original_addr.as_str()));
    let response = reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(2)).build().unwrap()
        .get(format!("http://{original_addr}/_xget/status")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    controller.stop().await.unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn failed_disk_commit_restores_the_previous_listener_and_config() {
    use std::os::windows::fs::OpenOptionsExt;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = fixture();
    let path = dir.0.join("proxy.toml");
    let mut config = Config::default();
    config.ca.dir = Some(dir.0.join("ca"));
    config.proxy.listen_addr = "127.0.0.1:0".into();
    let controller = ProxyController::new(config.clone(), Some(path.clone())).unwrap();
    controller.save_config_to_disk(&config).unwrap();
    controller.start().await.unwrap();
    let original_addr = controller.snapshot().mode_a_addr.unwrap();
    let original_bytes = std::fs::read(&path).unwrap();
    let lock = std::fs::OpenOptions::new().read(true).share_mode(1).open(&path).unwrap();

    config.xget.max_concurrency += 1;
    let err = controller.update_config(config.clone(), true, true).await.unwrap_err();
    assert!(format!("{err:#}").contains("已恢复原代理"));
    drop(lock);
    assert!(std::fs::read(&path).unwrap() == original_bytes);
    assert_eq!(controller.snapshot().mode_a_addr.as_deref(), Some(original_addr.as_str()));
    assert_ne!(controller.config().xget.max_concurrency, config.xget.max_concurrency);
    assert!(!std::fs::read_dir(&dir.0).unwrap().any(|entry| entry.unwrap().path().extension().is_some_and(|ext| ext == "tmp")));
    controller.stop().await.unwrap();
}

#[tokio::test]
async fn pac_requires_a_running_forward_listener() {
    let dir = fixture();
    let mut config = Config::default();
    config.ca.dir = Some(dir.0.join("ca"));
    let controller = ProxyController::new(config, Some(dir.0.join("proxy.toml"))).unwrap();
    let err = controller.set_sysproxy_pac(true).unwrap_err();
    assert!(err.to_string().contains("请先启动本地正向代理"));
}

#[cfg(windows)]
#[tokio::test]
async fn locked_hosts_keeps_listener_available_until_stop_can_be_retried() {
    use std::os::windows::fs::OpenOptionsExt;
    use xget_proxy::{controller::ProxyRunState, hosts::read_managed_entries};

    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = fixture();
    std::fs::create_dir_all(&dir.0).unwrap();
    let hosts = dir.0.join("hosts");
    std::fs::write(&hosts, "127.0.0.1 localhost\r\n").unwrap();
    let mut config = Config::default();
    config.ca.dir = Some(dir.0.join("ca"));
    config.proxy.listen_addr = "127.0.0.1:0".into();
    config.transparent.enabled = true;
    config.transparent.hosts_path = Some(hosts.clone());
    config.transparent.https_port = 0;
    config.transparent.http_port = 0;
    let controller = ProxyController::new(config, Some(dir.0.join("proxy.toml"))).unwrap();
    controller.start().await.unwrap();
    let addr = controller.snapshot().mode_a_addr.unwrap();
    assert!(!read_managed_entries(&hosts).unwrap().is_empty());
    let lock = std::fs::OpenOptions::new().read(true).share_mode(1).open(&hosts).unwrap();

    assert!(format!("{:#}", controller.stop().await.unwrap_err()).contains("恢复 hosts"));
    let snapshot = controller.snapshot();
    assert_eq!(snapshot.status, ProxyRunState::Running);
    assert!(snapshot.error.unwrap().contains("恢复 hosts"));
    let response = reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(2))
        .build().unwrap().get(format!("http://{addr}/_xget/status")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(!read_managed_entries(&hosts).unwrap().is_empty());

    drop(lock);
    controller.stop().await.unwrap();
    let snapshot = controller.snapshot();
    assert_eq!(snapshot.status, ProxyRunState::Stopped);
    assert!(snapshot.error.is_none());
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    assert_eq!(std::fs::read_to_string(hosts).unwrap(), "127.0.0.1 localhost\r\n");
}

#[tokio::test]
async fn normal_exit_remembers_running_proxy_without_starting_it_on_reopen() {
    use xget_proxy::controller::ProxyRunState;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = fixture();
    let path = dir.0.join("proxy.toml");
    let mut config = Config::default();
    config.ca.dir = Some(dir.0.join("ca"));
    config.proxy.listen_addr = "127.0.0.1:0".into();
    let controller = ProxyController::new(config, Some(path.clone())).unwrap();
    let mut stale_config = controller.config();
    controller.start().await.unwrap();
    stale_config.xget.max_concurrency += 1;
    controller.update_config(stale_config, true, true).await.unwrap();
    controller.shutdown_all().await.unwrap();
    assert_eq!(controller.status(), ProxyRunState::Stopped);
    drop(controller);

    let (saved, loaded_path) = Config::load_or_default(Some(&path)).unwrap();
    let reopened = ProxyController::new(saved, loaded_path).unwrap();
    assert!(reopened.snapshot().last_proxy_enabled);
    assert_eq!(reopened.status(), ProxyRunState::Stopped);
    assert!(reopened.snapshot().mode_a_addr.is_none());

    reopened.start().await.unwrap();
    reopened.stop().await.unwrap();
    reopened.shutdown_all().await.unwrap();
    let (saved, _) = Config::load_or_default(Some(&path)).unwrap();
    assert!(!saved.last_proxy_enabled);

    reopened.restart().await.unwrap();
    reopened.shutdown_all().await.unwrap();
    let (saved, _) = Config::load_or_default(Some(&path)).unwrap();
    assert!(saved.last_proxy_enabled);
}

fn fixture() -> Fixture {
    let root = std::env::var_os("XGET_TEST_SCRATCH").map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    Fixture(root.join(format!("xget-controller-{}-{}", std::process::id(), rand::random::<u64>())))
}
