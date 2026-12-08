#![cfg(target_os = "linux")]

use xget_proxy::config::TransparentConfig;
use xget_proxy::hosts::{read_managed_entries, HostsGuard};

#[test]
fn linux_mode_b_defaults_to_the_primary_loopback_address() {
    assert_eq!(TransparentConfig::default().bind_ip, "127.0.0.1");
}

#[test]
fn custom_hosts_path_restores_entries_without_privileged_helper() {
    let path =
        std::env::temp_dir().join(format!("xget-linux-hosts-{:032x}", rand::random::<u128>()));
    let original = "127.0.0.1 localhost\n";
    std::fs::write(&path, original).unwrap();
    let mut guard =
        HostsGuard::install(path.clone(), "127.0.0.1", &["example.invalid".into()]).unwrap();
    let entries = read_managed_entries(&path).unwrap();
    guard.restore_now().unwrap();
    let restored = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(entries, ["127.0.0.1 example.invalid"]);
    assert_eq!(restored, original);
}

fn signal_cleanup(signal: &str, fail_first: bool) {
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    use xget_proxy::config::Config;

    struct Fixture {
        child: Child,
        dir: std::path::PathBuf,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    fn wait_until(mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !ready() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for proxy/hosts lifecycle"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    let dir =
        std::env::temp_dir().join(format!("xget-hosts-signal-{:032x}", rand::random::<u128>()));
    std::fs::create_dir(&dir).unwrap();
    let hosts = dir.join("hosts");
    let baseline = "127.0.0.1 localhost\n";
    std::fs::write(&hosts, baseline).unwrap();
    let mut config = Config::default();
    config.proxy.enabled = false;
    config.transparent.enabled = true;
    config.transparent.manage_hosts = true;
    config.transparent.hosts_path = Some(hosts.clone());
    config.transparent.https_port = 0;
    config.transparent.http_port = 0;
    let config_file = dir.join("config.toml");
    std::fs::write(&config_file, toml::to_string(&config).unwrap()).unwrap();
    let log = dir.join("log");
    let child = Command::new(env!("CARGO_BIN_EXE_xget-proxy"))
        .args(["--config"])
        .arg(&config_file)
        .arg("run")
        .env("HOME", &dir)
        .env("XDG_DATA_HOME", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .stdout(Stdio::from(std::fs::File::create(&log).unwrap()))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut fixture = Fixture { child, dir };
    wait_until(|| read_managed_entries(&hosts).is_ok_and(|entries| !entries.is_empty()));
    let send = |pid: u32| {
        assert!(Command::new("/usr/bin/kill")
            .args([signal, &pid.to_string()])
            .status()
            .unwrap()
            .success());
    };
    if fail_first {
        let backup = fixture.dir.join("temporarily-missing");
        std::fs::rename(&hosts, &backup).unwrap();
        send(fixture.child.id());
        wait_until(|| {
            std::fs::read_to_string(&log).is_ok_and(|text| text.contains("proxy remains running"))
        });
        assert!(fixture.child.try_wait().unwrap().is_none());
        std::fs::rename(backup, &hosts).unwrap();
    }
    send(fixture.child.id());
    let mut status = None;
    wait_until(|| {
        status = fixture.child.try_wait().unwrap();
        status.is_some()
    });
    assert!(status.unwrap().success());
    assert_eq!(std::fs::read_to_string(&hosts).unwrap(), baseline);
}

#[test]
fn sigint_restores_a_custom_hosts_file() {
    signal_cleanup("-INT", false);
}

#[test]
fn sigterm_keeps_the_proxy_alive_until_hosts_cleanup_can_retry() {
    signal_cleanup("-TERM", true);
}
