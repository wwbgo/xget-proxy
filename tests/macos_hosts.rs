#![cfg(target_os = "macos")]

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Fixture { root: PathBuf, child: Option<Child> }
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child { let _ = child.kill(); let _ = child.wait(); }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn default_low_ports_bind_to_loopback_without_admin() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let cfg = xget_proxy::config::TransparentConfig::default();
        let listeners = xget_proxy::proxy_transparent::bind_transparent_proxy(&cfg).await.unwrap();
        assert_eq!(listeners.https_addr.to_string(), "127.0.0.1:443");
        assert_eq!(listeners.http_addr.unwrap().to_string(), "127.0.0.1:80");
        assert!(TcpStream::connect("127.0.0.1:443").is_ok());
        assert!(TcpStream::connect("127.0.0.1:80").is_ok());
    });
}

#[test]
fn sigterm_restores_custom_hosts_without_elevation() {
    let root = std::env::temp_dir().join(format!("xget-mac-hosts-{:032x}", rand::random::<u128>()));
    fs::create_dir(&root).unwrap();
    let mut fixture = Fixture { root, child: None };
    let hosts = fixture.root.join("hosts");
    let config = fixture.root.join("xget-proxy.toml");
    let baseline = "127.0.0.1 localhost\n";
    fs::write(&hosts, baseline).unwrap();
    let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reserved.local_addr().unwrap();
    fs::write(&config, format!("[proxy]\nenabled = false\n[transparent]\nenabled = true\nhttps_port = {}\nhttp_port = 0\nhosts_path = {:?}\n[ca]\ndir = {:?}\n", addr.port(), hosts.to_str().unwrap(), fixture.root.join("ca").to_str().unwrap())).unwrap();
    drop(reserved);
    fixture.child = Some(Command::new(env!("CARGO_BIN_EXE_xget-proxy")).arg("--config").arg(config).stdout(Stdio::null()).spawn().unwrap());
    let child = fixture.child.as_mut().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !fs::read_to_string(&hosts).unwrap().contains("127.0.0.1 github.com") || TcpStream::connect(addr).is_err() {
        assert!(child.try_wait().unwrap().is_none(), "proxy exited before hosts setup");
        assert!(Instant::now() < deadline, "proxy did not start");
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(Command::new("/bin/kill").args(["-TERM", &child.id().to_string()]).status().unwrap().success());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() { assert!(status.success()); break; }
        assert!(Instant::now() < deadline, "proxy did not exit on SIGTERM");
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(fs::read_to_string(hosts).unwrap(), baseline);
}
