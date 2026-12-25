fn client_proxy_env(addr: &str, windows: bool) -> String {
    if windows {
        format!("$env:HTTPS_PROXY=\"http://{addr}\"; $env:HTTP_PROXY=\"http://{addr}\"")
    } else {
        let url = crate::shell_quote(&format!("http://{addr}"));
        format!("export HTTPS_PROXY={url} HTTP_PROXY={url} http_proxy={url}")
    }
}

fn client_git_command(addr: &str, windows: bool) -> String {
    let (backend, url) = if windows {
        ("-c http.sslBackend=schannel ", format!("http://{addr}"))
    } else {
        ("", crate::shell_quote(&format!("http://{addr}")))
    };
    format!("git {backend}-c http.proxy={url} ls-remote https://github.com/xixu-me/xget.git HEAD")
}

#[cfg(test)]
mod platform_command_tests {
    use super::*;

    #[test]
    fn mac_commands_use_posix_shell_and_native_git_trust() {
        let addr = "127.0.0.1:17890";
        assert_eq!(client_proxy_env(addr, false), "export HTTPS_PROXY='http://127.0.0.1:17890' HTTP_PROXY='http://127.0.0.1:17890' http_proxy='http://127.0.0.1:17890'");
        assert!(!client_git_command(addr, false).contains("schannel"));
        assert!(client_git_command(addr, true).contains("http.sslBackend=schannel"));
        assert!(client_proxy_env(addr, true).starts_with("$env:HTTPS_PROXY="));
    }

    #[test]
    fn shell_data_quotes_apostrophes_and_keeps_other_characters_literal() {
        assert_eq!(crate::shell_quote("office's $PAC\nnext"), "'office'\\''s $PAC\nnext'");
    }
}

use crate::ca::{self, CertAuthority};
use crate::config::Config;
use crate::hosts::{default_hosts_path, HostsGuard};
use crate::history::{HistoryEntry, HistoryStore};
use crate::proxy_http;
use crate::proxy_transparent;
use crate::router::{builtin_catalog, Router};
use crate::stats::{ProxyStats, StatsSnapshot};
use crate::sysproxy::{PacResume, SysProxyManager, SysProxyState};
use crate::upstream::UpstreamEngine;
use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tracing::{error, info};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyRunState {
    Stopped,
    Starting,
    Running,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlatformInfo {
    pub key: String,
    pub category: String,
    pub host: String,
    pub prefix: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RewritePreview {
    pub matched: bool,
    pub platform_key: Option<String>,
    pub original_url: String,
    pub target_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ControllerSnapshot {
    pub status: ProxyRunState,
    pub error: Option<String>,
    pub mode_a_addr: Option<String>,
    pub mode_b_addr: Option<String>,
    pub uptime_secs: u64,
    pub stats: StatsSnapshot,
    pub config: Config,
    pub config_path: String,
    pub data_dir: String,
    pub ca_cert_path: String,
    pub ca_fingerprint: String,
    pub ca_installed_user: bool,
    pub ca_installed_machine: bool,
    pub sysproxy: SysProxyState,
    pub sysproxy_pac_managed: bool,
    pub sysproxy_pac_cleanup_pending: bool,
    pub platforms: Vec<PlatformInfo>,
    pub active_hosts: Vec<String>,
    pub windows: bool,
    pub ps_env_cmd: String,
    pub cmd_env_cmd: String,
    pub git_proxy_cmd: String,
    pub pac_url: String,
    pub history: Vec<HistoryEntry>,
    pub last_proxy_enabled: bool,
}

async fn restore_hosts(guard: Arc<Mutex<Option<HostsGuard>>>) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        match guard.lock().unwrap().as_mut() {
            Some(guard) => guard.restore_now(),
            None => Ok(()),
        }
    }).await.context("hosts restore worker failed")?
}

struct RunningHandle {
    addresses: BoundAddresses,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
    hosts_guard: Arc<Mutex<Option<HostsGuard>>>,
}

#[derive(Clone, Copy, Default)]
struct BoundAddresses {
    forward: Option<SocketAddr>,
    tls: Option<SocketAddr>,
    http: Option<SocketAddr>,
}

#[derive(Default)]
struct ReservedSockets(std::collections::HashMap<SocketAddr, tokio::net::TcpListener>);

impl ReservedSockets {
    async fn reserve(cfg: &Config, in_use: BoundAddresses) -> Result<Self> {
        let (_, endpoints) = listener_addresses(cfg)?;
        let mut result = Self::default();
        for (index, endpoint) in endpoints.into_iter().enumerate() {
            let Some(endpoint) = endpoint else { continue };
            if endpoint.port() != 0 && [in_use.forward, in_use.tls, in_use.http].contains(&Some(endpoint)) {
                continue;
            }
            let socket = if index == 0 { tokio::net::TcpListener::bind(endpoint).await }
                else { proxy_transparent::bind_mode_b(endpoint).await }
                .with_context(|| format!("无法绑定监听地址 {endpoint}"))?;
            result.0.insert(endpoint, socket);
        }
        Ok(result)
    }

    async fn bind(&mut self, endpoint: SocketAddr, transparent: bool) -> Result<tokio::net::TcpListener> {
        if let Some(listener) = self.0.remove(&endpoint) { return Ok(listener); }
        if transparent { proxy_transparent::bind_mode_b(endpoint).await }
        else { tokio::net::TcpListener::bind(endpoint).await }
            .with_context(|| format!("无法绑定监听地址 {endpoint}"))
    }
}

fn listener_addresses(cfg: &Config) -> Result<(BoundAddresses, [Option<SocketAddr>; 3])> {
    anyhow::ensure!(cfg.proxy.enabled || cfg.transparent.enabled, "至少启用一种代理模式");
    let forward = cfg.proxy.enabled.then(|| -> Result<_> {
        let configured = cfg.proxy.listen_addr.trim();
        let addr: SocketAddr = if let Some(port) = configured.strip_prefix("localhost:") {
            SocketAddr::from(([127, 0, 0, 1], port.parse::<u16>().context("本地代理端口无效")?))
        } else {
            configured.parse().context("正向代理地址必须是 IP:端口")?
        };
        anyhow::ensure!(addr.ip().is_loopback(), "正向代理只能绑定回环地址");
        Ok(addr)
    }).transpose()?;
    let mut addresses = BoundAddresses { forward, ..Default::default() };
    if cfg.transparent.enabled {
        let ip: IpAddr = cfg.transparent.bind_ip.parse().context("透明代理地址必须是回环 IP")?;
        anyhow::ensure!(ip.is_loopback(), "透明代理只能绑定回环地址");
        addresses.tls = Some(SocketAddr::new(ip, cfg.transparent.https_port));
        addresses.http = (cfg.transparent.http_port != 0).then(|| SocketAddr::new(ip, cfg.transparent.http_port));
    }
    let endpoints = [addresses.forward, addresses.tls, addresses.http];
    let mut used = HashSet::new();
    anyhow::ensure!(endpoints.into_iter().flatten().all(|a| a.port() == 0 || used.insert(a)), "代理监听地址不能重复");
    Ok((addresses, endpoints))
}

fn preserve_bound_ports(mut cfg: Config, addresses: BoundAddresses) -> Config {
    if let Some(addr) = addresses.forward { cfg.proxy.listen_addr = addr.to_string(); }
    if let Some(addr) = addresses.tls { cfg.transparent.https_port = addr.port(); }
    if let Some(addr) = addresses.http { cfg.transparent.http_port = addr.port(); }
    cfg
}

#[derive(Clone)]
struct LiveMeta {
    status: ProxyRunState,
    error: Option<String>,
    mode_a_addr: Option<SocketAddr>,
    mode_b_addr: Option<SocketAddr>,
    started_at: Option<Instant>,
    stats: Arc<ProxyStats>,
    ca_installed_user: bool,
    ca_installed_machine: bool,
}

struct PendingConfig { temporary: PathBuf, destination: PathBuf }

impl PendingConfig {
    fn commit(self) -> Result<()> {
        std::fs::rename(&self.temporary, &self.destination)
            .with_context(|| format!("无法替换配置文件 {}", self.destination.display()))
    }
}
impl Drop for PendingConfig {
    fn drop(&mut self) { let _ = std::fs::remove_file(&self.temporary); }
}

pub struct ProxyController {
    config: RwLock<Config>,
    config_path: RwLock<PathBuf>,
    ca: Arc<CertAuthority>,
    meta: RwLock<LiveMeta>,
    runtime: AsyncMutex<Option<RunningHandle>>,
    sysproxy: SysProxyManager,
    history: Arc<HistoryStore>,
    version_counter: AtomicU64,
    change_tx: watch::Sender<u64>,
}

impl ProxyController {
    pub fn new(cfg: Config, loaded_path: Option<PathBuf>) -> Result<Arc<Self>> {
        let ca_dir = cfg.ca_dir();
        let ca = Arc::new(CertAuthority::load_or_create(&ca_dir)?);

        // Determine writable default config path for saving GUI changes
        let config_path = loaded_path.unwrap_or_else(|| {
            let local_cwd = PathBuf::from("xget-proxy.toml");
            if local_cwd.exists() {
                local_cwd
            } else {
                Config::default_data_dir().join("config.toml")
            }
        });

        let ca_user = ca::is_root_ca_installed(&ca.cert_path(), false);
        let ca_machine = ca::is_root_ca_installed(&ca.cert_path(), true);

        let (change_tx, _) = watch::channel(0u64);

        Ok(Arc::new(Self {
            config: RwLock::new(cfg),
            config_path: RwLock::new(config_path),
            ca,
            meta: RwLock::new(LiveMeta {
                status: ProxyRunState::Stopped,
                error: None,
                mode_a_addr: None,
                mode_b_addr: None,
                started_at: None,
                stats: Arc::new(ProxyStats::default()),
                ca_installed_user: ca_user,
                ca_installed_machine: ca_machine,
            }),
            runtime: AsyncMutex::new(None),
            sysproxy: SysProxyManager::default(),
            history: Arc::new(HistoryStore::default()),
            version_counter: AtomicU64::new(0),
            change_tx,
        }))
    }

    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_tx.subscribe()
    }

    fn notify_changed(&self) {
        let v = self.version_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = self.change_tx.send(v);
    }

    pub fn config(&self) -> Config {
        self.config.read().unwrap().clone()
    }

    pub fn config_path(&self) -> PathBuf {
        self.config_path.read().unwrap().clone()
    }

    pub fn is_running(&self) -> bool {
        self.meta.read().unwrap().status == ProxyRunState::Running
    }

    pub fn status(&self) -> ProxyRunState {
        self.meta.read().unwrap().status.clone()
    }

    pub async fn start(self: &Arc<Self>) -> Result<()> {
        let mut runtime = self.runtime.lock().await;
        if runtime.as_ref().is_some_and(|h| !h.join_handle.is_finished()) {
            return Ok(());
        }
        if runtime.is_some() {
            self.stop_locked(&mut runtime).await?;
        }
        let cfg = self.config();
        let result = self.start_locked(&cfg, &mut runtime, ReservedSockets::default()).await;
        if let Err(ref e) = result { self.set_error(format!("启动代理失败：{e:#}")); }
        if result.is_ok() {
            self.remember_proxy_state(true);
        }
        result
    }

    async fn start_locked(
        self: &Arc<Self>, cfg: &Config, runtime: &mut Option<RunningHandle>, mut sockets: ReservedSockets,
    ) -> Result<()> {
        let (requested, _) = listener_addresses(cfg)?;
        let router = Arc::new(Router::from_config(&cfg.routing, &cfg.xget.nodes));
        let stats = Arc::new(ProxyStats::default());
        let engine = Arc::new(UpstreamEngine::new_with_options(
            cfg.xget.clone(),
            router.clone(),
            stats.clone(),
            self.history.clone(),
            cfg.proxy.passthrough_proxy.clone(),
        )?);
        let mode_a = if let Some(endpoint) = requested.forward {
            let listener = sockets.bind(endpoint, false).await?;
            let state = proxy_http::HttpProxyState {
                cfg: cfg.proxy.clone(), engine: engine.clone(), ca: self.ca.clone(),
                bound_addr: listener.local_addr()?,
            };
            Some((listener, Arc::new(state)))
        } else { None };
        let mode_b = if let Some(endpoint) = requested.tls {
            let https_listener = sockets.bind(endpoint, true).await?;
            let https_addr = SocketAddr::new(endpoint.ip(), https_listener.local_addr()?.port());
            let (http_listener, http_addr) = if let Some(endpoint) = requested.http {
                let listener = sockets.bind(endpoint, true).await?;
                let addr = SocketAddr::new(endpoint.ip(), listener.local_addr()?.port());
                (Some(listener), Some(addr))
            } else { (None, None) };
            Some(proxy_transparent::TransparentListeners { https_listener, https_addr, http_listener, http_addr })
        } else { None };

        let hosts_guard = if cfg.transparent.enabled && cfg.transparent.manage_hosts {
            let hosts_path = cfg
                .transparent
                .hosts_path
                .clone()
                .unwrap_or_else(default_hosts_path);
            let active_hosts = router.active_hosts();
            let bind_ip = cfg.transparent.bind_ip.clone();
            match tokio::task::spawn_blocking(move || {
                HostsGuard::install(hosts_path, &bind_ip, &active_hosts)
            }).await.context("hosts install worker failed")? {
                Ok(g) => Some(g),
                Err(e) => {
                    let msg = format!("写入系统 hosts 文件失败（需要管理员权限）: {:#}", e);
                    return Err(anyhow!(msg));
                }
            }
        } else {
            None
        };

        let mode_a_addr = mode_a.as_ref().map(|(_, s)| s.bound_addr);
        let mode_b_addr = mode_b.as_ref().map(|l| l.https_addr);
        let addresses = BoundAddresses { forward: mode_a_addr, tls: mode_b_addr, http: mode_b.as_ref().and_then(|l| l.http_addr) };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ca = self.ca.clone();
        let ctrl_weak = Arc::downgrade(self);
        let hosts_guard = Arc::new(Mutex::new(hosts_guard));
        let task_hosts_guard = hosts_guard.clone();

        let started_at = Instant::now();
        {
            let mut m = self.meta.write().unwrap();
            m.status = ProxyRunState::Running;
            m.error = None;
            m.mode_a_addr = mode_a_addr;
            m.mode_b_addr = mode_b_addr;
            m.started_at = Some(started_at);
            m.stats = stats.clone();
        }

        let join_handle = tokio::spawn(async move {
            let res = match (mode_a, mode_b) {
                (Some((l_a, s_a)), Some(l_b)) => {
                    let mode_a_crl = vec![ca::crl_url_for_addr(s_a.bound_addr)];
                    let fut_a = proxy_http::serve_forward_proxy(l_a, s_a, shutdown_rx.clone());
                    let fut_b = proxy_transparent::serve_transparent_proxy_with_crl(
                        l_b,
                        engine,
                        ca,
                        mode_a_crl,
                        shutdown_rx,
                    );
                    tokio::try_join!(fut_a, fut_b).map(|_| ())
                }
                (Some((l_a, s_a)), None) => {
                    proxy_http::serve_forward_proxy(l_a, s_a, shutdown_rx).await
                }
                (None, Some(l_b)) => {
                    proxy_transparent::serve_transparent_proxy(l_b, engine, ca, shutdown_rx).await
                }
                (None, None) => Ok(()),
            };

            if let Err(e) = res {
                error!(error = %e, "proxy server exited with error");
                let hosts_detail = restore_hosts(task_hosts_guard).await
                    .err()
                    .map(|e| format!("；恢复 hosts 失败：{e:#}"))
                    .unwrap_or_default();
                if let Some(ctrl) = ctrl_weak.upgrade() {
                    let restore = ctrl.sysproxy.disable_pac().err();
                    let detail = restore.map(|e| format!("；恢复系统 PAC 失败：{e:#}")).unwrap_or_default();
                    ctrl.set_error(format!(
                        "代理运行异常退出：{e:#}{hosts_detail}{detail}"
                    ));
                }
            }
        });

        *runtime = Some(RunningHandle {
            addresses,
            shutdown_tx,
            join_handle,
            hosts_guard,
        });

        info!(?mode_a_addr, ?mode_b_addr, "managed proxy started");
        self.notify_changed();
        Ok(())
    }

    pub async fn stop(self: &Arc<Self>) -> Result<()> {
        self.stop_with_preference(true).await
    }

    async fn stop_with_preference(&self, remember_disabled: bool) -> Result<()> {
        let mut runtime = self.runtime.lock().await;
        match self.stop_locked(&mut runtime).await {
            Ok(_) => {
                if remember_disabled {
                    self.remember_proxy_state(false);
                }
                Ok(())
            },
            Err(e) => {
                self.meta.write().unwrap().error = Some(format!("停止代理失败：{e:#}"));
                self.notify_changed();
                Err(e)
            }
        }
    }

    async fn stop_locked(&self, runtime: &mut Option<RunningHandle>) -> Result<Option<PacResume>> {
        // A failed restore must not turn off a listener still referenced by the OS.
        let previous = self.sysproxy.release_pac().context("恢复系统 PAC 失败，代理未停止")?;
        let hosts_error = match runtime.as_ref() {
            Some(handle) => restore_hosts(handle.hosts_guard.clone()).await.err(),
            None => None,
        };
        if let Some(e) = hosts_error {
            let mut message = format!("恢复 hosts 失败：{e:#}。解除文件占用或检查权限后，重试停止。");
            if runtime.as_ref().is_some_and(|h| !h.join_handle.is_finished()) {
                if let Err(pac_error) = self.resume_pac(previous, runtime) {
                    message.push_str(&format!(" 重新启用 PAC 失败：{pac_error:#}"));
                }
            }
            self.meta.write().unwrap().error = Some(message.clone());
            self.notify_changed();
            return Err(anyhow!(message));
        }
        if let Some(handle) = runtime.as_mut() {
            let _ = handle.shutdown_tx.send(true);
            let joined = tokio::time::timeout(Duration::from_secs(10), &mut handle.join_handle)
                .await.context("代理连接未按时关闭；请重试停止")?;
            *runtime = None;
            if let Err(e) = joined {
                self.set_error(format!("代理关闭异常：{e}"));
                return Err(e.into());
            }
        }
        {
            let mut m = self.meta.write().unwrap();
            m.status = ProxyRunState::Stopped;
            m.error = None;
            m.mode_a_addr = None;
            m.mode_b_addr = None;
            m.started_at = None;
        }
        self.notify_changed();
        Ok(previous)
    }

    fn remember_proxy_state(&self, enabled: bool) {
        self.config.write().unwrap().last_proxy_enabled = enabled;
        let cfg = self.config();
        if let Err(error) = self.save_config_to_disk(&cfg) {
            tracing::warn!(%error, "无法保存代理状态");
        }
        self.notify_changed();
    }

    pub async fn restart(self: &Arc<Self>) -> Result<()> {
        let mut runtime = self.runtime.lock().await;
        self.restart_locked(&mut runtime).await
    }

    pub(crate) async fn restart_if_running(self: &Arc<Self>) -> Result<()> {
        let mut runtime = self.runtime.lock().await;
        if self.is_running()
            && runtime.as_ref().is_some_and(|handle| {
                !handle.join_handle.is_finished() && !*handle.shutdown_tx.borrow()
            })
        {
            self.restart_locked(&mut runtime).await?;
        }
        Ok(())
    }

    async fn restart_locked(self: &Arc<Self>, runtime: &mut Option<RunningHandle>) -> Result<()> {
        let cfg = self.config();
        let cfg = preserve_bound_ports(cfg, runtime.as_ref().map(|h| h.addresses).unwrap_or_default());
        let previous = self.stop_locked(runtime).await?;
        if let Err(e) = self.start_locked(&cfg, runtime, ReservedSockets::default()).await {
            self.set_error(format!("重启代理失败：{e:#}"));
            return Err(e);
        }
        if !cfg.last_proxy_enabled {
            self.remember_proxy_state(true);
        }
        self.resume_pac(previous, runtime)
    }

    fn resume_pac(&self, previous: Option<PacResume>, runtime: &Option<RunningHandle>) -> Result<()> {
        if let (Some(previous), Some(addr)) = (previous, runtime.as_ref().and_then(|h| h.addresses.forward)) {
            self.sysproxy.resume_pac(&format!("http://{addr}/proxy.pac"), &previous)?;
            self.notify_changed();
        }
        Ok(())
    }

    pub async fn update_config(
        self: &Arc<Self>,
        mut new_cfg: Config,
        save_to_disk: bool,
        restart_if_running: bool,
    ) -> Result<()> {
        // Normalize & validate
        new_cfg.xget.nodes = new_cfg
            .xget
            .nodes
            .into_iter()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if new_cfg.xget.nodes.is_empty() {
            return Err(anyhow!("至少需要配置一个 Xget 上游节点（例如 https://xget.xi-xu.me）"));
        }
        for n in &new_cfg.xget.nodes {
            if !n.starts_with("http://") && !n.starts_with("https://") {
                return Err(anyhow!("Xget 节点地址必须以 http:// 或 https:// 开头: {}", n));
            }
        }
        if new_cfg.proxy.listen_addr.trim().is_empty() {
            return Err(anyhow!("监听地址不能为空"));
        }
        new_cfg.proxy.listen_addr = new_cfg.proxy.listen_addr.trim().to_string();
        new_cfg.proxy.passthrough_proxy = new_cfg
            .proxy
            .passthrough_proxy
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        new_cfg.xget.upstream_proxy = new_cfg
            .xget
            .upstream_proxy
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        new_cfg.xget.max_concurrency = new_cfg.xget.max_concurrency.clamp(1, 32);

        let (validated_addrs, _) = listener_addresses(&new_cfg)?;
        if let (Some(forward_addr), Some(pp)) =
            (validated_addrs.forward, new_cfg.proxy.passthrough_proxy.as_deref())
        {
            let parsed_pp = url::Url::parse(pp).context("直通上游代理 URL 无效")?;
            anyhow::ensure!(
                matches!(parsed_pp.scheme(), "http" | "https") && parsed_pp.host_str().is_some(),
                "直通上游代理必须使用 http:// 或 https:// 且包含主机地址"
            );
            let pp_port = parsed_pp.port_or_known_default().unwrap_or(80);
            let pp_host = parsed_pp.host_str().unwrap_or_default().trim_matches(['[', ']']);
            let same_loopback = (pp_host.eq_ignore_ascii_case("localhost")
                && matches!(
                    forward_addr.ip(),
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                        | std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                ))
                || pp_host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip == forward_addr.ip());
            anyhow::ensure!(
                !(same_loopback && pp_port == forward_addr.port()),
                "直通上游代理不能指向 xget-proxy 自身的监听地址"
            );
        }
        for node in &new_cfg.xget.nodes {
            let parsed = url::Url::parse(node).context("Xget 节点 URL 无效")?;
            anyhow::ensure!(parsed.host_str().is_some() && parsed.username().is_empty() && parsed.password().is_none()
                && parsed.query().is_none() && parsed.fragment().is_none(), "Xget 节点 URL 不允许凭据、查询或片段");
        }
        let mut runtime = self.runtime.lock().await;
        let old_cfg = self.config();
        new_cfg.last_proxy_enabled = old_cfg.last_proxy_enabled;
        anyhow::ensure!(new_cfg.ca.dir == old_cfg.ca.dir, "CA 目录只能在程序重新启动前通过 TOML 修改");
        let router = Arc::new(Router::from_config(&new_cfg.routing, &new_cfg.xget.nodes));
        UpstreamEngine::new_with_options(
            new_cfg.xget.clone(),
            router,
            Arc::new(ProxyStats::default()),
            Arc::new(HistoryStore::default()),
            new_cfg.proxy.passthrough_proxy.clone(),
        )?;
        let pending = save_to_disk.then(|| self.stage_config(&new_cfg)).transpose()?;
        let old_addresses = runtime.as_ref().filter(|h| !h.join_handle.is_finished()).map(|h| h.addresses);
        if let Some(old_addresses) = old_addresses {
            anyhow::ensure!(restart_if_running, "代理正在运行；请使用保存并应用");
            let mut effective = new_cfg.clone();
            if effective.proxy.listen_addr == old_cfg.proxy.listen_addr {
                if let Some(addr) = old_addresses.forward { effective.proxy.listen_addr = addr.to_string(); }
            }
            if effective.transparent.bind_ip == old_cfg.transparent.bind_ip && effective.transparent.https_port == 0 {
                if let Some(addr) = old_addresses.tls { effective.transparent.https_port = addr.port(); }
            }
            // Hold new sockets throughout the switch. A bind failure leaves old connections untouched.
            let reserved = ReservedSockets::reserve(&effective, old_addresses).await?;
            let previous = self.stop_locked(&mut runtime).await?;
            let applied = async {
                self.start_locked(&effective, &mut runtime, reserved).await?;
                self.resume_pac(previous.clone(), &runtime)?;
                if let Some(pending) = pending { pending.commit()?; }
                Ok::<_, anyhow::Error>(())
            }.await;
            if let Err(e) = applied {
                let rollback = async {
                    self.stop_locked(&mut runtime).await?;
                    let old = preserve_bound_ports(old_cfg, old_addresses);
                    self.start_locked(&old, &mut runtime, ReservedSockets::default()).await?;
                    self.resume_pac(previous, &runtime)
                }.await;
                if let Err(rollback) = rollback {
                    let msg = format!("应用配置失败：{e:#}；恢复原代理时失败：{rollback:#}");
                    if !self.is_running() { self.set_error(msg.clone()); }
                    return Err(anyhow!(msg));
                }
                return Err(e.context("应用失败，已恢复原代理和配置"));
            }
        } else {
            if let Some(pending) = pending { pending.commit()?; }
        }
        *self.config.write().unwrap() = new_cfg;
        self.notify_changed();
        Ok(())
    }

    fn stage_config(&self, cfg: &Config) -> Result<PendingConfig> {
        let destination = self.config_path();
        if let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).with_context(|| format!("无法创建目录 {}", parent.display()))?;
        }
        let body = toml::to_string_pretty(cfg).context("无法序列化配置")?;
        let temporary = destination.with_extension(format!("{:016x}.tmp", rand::random::<u64>()));
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        let pending = PendingConfig { temporary, destination };
        let saved = file.write_all(body.as_bytes()).and_then(|_| file.sync_all());
        drop(file);
        saved?;
        Ok(pending)
    }

    pub fn save_config_to_disk(&self, cfg: &Config) -> Result<()> {
        self.stage_config(cfg)?.commit()
    }

    pub fn ensure_config_file_exists(&self) -> Result<PathBuf> {
        let path = self.config_path();
        if !path.exists() {
            let cfg = self.config();
            self.save_config_to_disk(&cfg)?;
        }
        Ok(path)
    }

    pub fn install_ca(&self, machine: bool) -> Result<String> {
        let out = ca::install_root_ca(&self.ca.cert_path(), machine)?;
        self.refresh_ca_status();
        Ok(out)
    }

    pub fn uninstall_ca(&self, machine: bool) -> Result<String> {
        let out = ca::uninstall_root_ca(&self.ca.cert_path(), machine)?;
        self.refresh_ca_status();
        Ok(out.unwrap_or_else(|| "本地 Root CA 未在所选信任库中找到".into()))
    }

    pub fn refresh_ca_status(&self) {
        let user = ca::is_root_ca_installed(&self.ca.cert_path(), false);
        let machine = ca::is_root_ca_installed(&self.ca.cert_path(), true);
        {
            let mut m = self.meta.write().unwrap();
            m.ca_installed_user = user;
            m.ca_installed_machine = machine;
        }
        self.notify_changed();
    }

    pub fn set_sysproxy_pac(&self, enable: bool) -> Result<()> {
        let runtime = self.runtime.try_lock().map_err(|_| anyhow!("正在切换代理，请稍后再试"))?;
        if enable {
            let addr = runtime.as_ref().filter(|h| !h.join_handle.is_finished())
                .and_then(|h| h.addresses.forward)
                .ok_or_else(|| anyhow!("请先启动本地正向代理，再启用系统 PAC"))?;
            self.sysproxy.enable_pac(&format!("http://{addr}/proxy.pac"))?;
        } else {
            self.sysproxy.disable_pac()?;
        }
        self.notify_changed();
        Ok(())
    }

    pub(crate) fn report_system_error(&self, message: String) {
        self.meta.write().unwrap().error = Some(message);
        self.notify_changed();
    }

    pub fn is_sysproxy_pac_managed(&self) -> bool {
        self.sysproxy.is_managed_active()
    }

    pub fn rewrite_preview(&self, url: &str) -> RewritePreview {
        let cfg = self.config();
        let router = Router::from_config(&cfg.routing, &cfg.xget.nodes);
        let node = cfg
            .xget
            .nodes
            .first()
            .map(|s| s.as_str())
            .unwrap_or("https://xget.xi-xu.me");
        match router.rewrite_url(url.trim(), node) {
            Some((m, target)) => RewritePreview {
                matched: true,
                platform_key: Some(m.platform_key),
                original_url: url.trim().to_string(),
                target_url: Some(target),
            },
            None => RewritePreview {
                matched: false,
                platform_key: None,
                original_url: url.trim().to_string(),
                target_url: None,
            },
        }
    }

    pub fn clear_history(&self) {
        self.history.clear();
        self.notify_changed();
    }

    pub async fn shutdown_all(self: &Arc<Self>) -> Result<()> {
        self.stop_with_preference(false).await
    }

    pub fn effective_listen_addr(&self) -> String {
        self.meta
            .read()
            .unwrap()
            .mode_a_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| self.config().proxy.listen_addr)
    }

    pub fn ps_env_command(&self) -> String {
        client_proxy_env(&self.effective_listen_addr(), cfg!(windows))
    }

    pub fn snapshot(&self) -> ControllerSnapshot {
        let cfg = self.config();
        let meta = self.meta.read().unwrap().clone();
        let router = Router::from_config(&cfg.routing, &cfg.xget.nodes);
        let active_keys: HashSet<&str> =
            router.active_specs().iter().map(|s| s.key.as_str()).collect();

        let platforms = builtin_catalog()
            .into_iter()
            .map(|s| PlatformInfo {
                enabled: active_keys.contains(s.key.as_str()),
                key: s.key,
                category: s.category.to_string(),
                host: s.host,
                prefix: s.prefix,
            })
            .collect();

        let effective_addr = meta
            .mode_a_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| cfg.proxy.listen_addr.clone());

        let uptime_secs = meta
            .started_at
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);

        let sysproxy = self.sysproxy.read_system_state();
        let (sysproxy_pac_managed, sysproxy_pac_cleanup_pending) = self.sysproxy.managed_status(&sysproxy);

        ControllerSnapshot {
            status: meta.status,
            error: meta.error,
            mode_a_addr: meta.mode_a_addr.map(|a| a.to_string()),
            mode_b_addr: meta.mode_b_addr.map(|a| a.to_string()),
            uptime_secs,
            stats: meta.stats.snapshot(),
            config: cfg.clone(),
            config_path: self.config_path().display().to_string(),
            data_dir: Config::default_data_dir().display().to_string(),
            ca_cert_path: self.ca.cert_path().display().to_string(),
            ca_fingerprint: self.ca.sha256_fingerprint(),
            ca_installed_user: meta.ca_installed_user,
            ca_installed_machine: meta.ca_installed_machine,
            sysproxy,
            sysproxy_pac_managed,
            sysproxy_pac_cleanup_pending,
            platforms,
            active_hosts: router.active_hosts(),
            windows: cfg!(windows),
            ps_env_cmd: client_proxy_env(&effective_addr, cfg!(windows)),
            cmd_env_cmd: if cfg!(windows) {
                format!("set HTTPS_PROXY=http://{effective_addr} && set HTTP_PROXY=http://{effective_addr}")
            } else {
                String::new()
            },
            git_proxy_cmd: client_git_command(&effective_addr, cfg!(windows)),
            pac_url: format!("http://{effective_addr}/proxy.pac"),
            history: self.history.snapshot(),
            last_proxy_enabled: cfg.last_proxy_enabled,
        }
    }

    fn set_error(&self, msg: String) {
        {
            let mut m = self.meta.write().unwrap();
            m.status = ProxyRunState::Error;
            m.error = Some(msg);
            m.mode_a_addr = None;
            m.mode_b_addr = None;
            m.started_at = None;
        }
        self.notify_changed();
    }
}
