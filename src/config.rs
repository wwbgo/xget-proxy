use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub xget: XgetConfig,
    pub proxy: ForwardProxyConfig,
    /// Last requested proxy state. Startup never auto-starts; the UI displays this as a reminder.
    pub last_proxy_enabled: bool,
    pub transparent: TransparentConfig,
    pub routing: RoutingConfig,
    pub ca: CaConfig,
    pub logging: LoggingConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct XgetConfig {
    /// Ordered list of Xget node base URLs (e.g. "https://xget.xi-xu.me", or your own CF Worker).
    pub nodes: Vec<String>,
    /// Maximum concurrent in-flight requests to Xget nodes (protects public nodes from 429).
    pub max_concurrency: usize,
    /// Minimum spacing in milliseconds between upstream requests across all tasks.
    pub min_interval_ms: u64,
    /// Maximum retry attempts on 429 / 502 / 503 / 504 / transient transport failures.
    pub max_retries: usize,
    /// Initial exponential backoff in milliseconds when Retry-After is absent.
    pub base_backoff_ms: u64,
    /// Maximum backoff cap in milliseconds.
    pub max_backoff_ms: u64,
    /// Per-request connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Overall response header timeout in seconds (streaming body continues without this limit).
    pub request_timeout_secs: u64,
    /// Max request body bytes buffered for retryability (covers Git Smart HTTP git-upload-pack POSTs).
    pub max_retry_body_bytes: usize,
    /// Optional HTTP/HTTPS proxy used specifically to reach the Xget node itself.
    /// Leave empty for direct connection (system HTTP_PROXY is intentionally ignored to prevent loops).
    pub upstream_proxy: Option<String>,
    /// Optional extra User-Agent fallback if client omits User-Agent.
    pub default_user_agent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ForwardProxyConfig {
    /// Whether Mode A (selective MITM HTTP/HTTPS forward proxy) is enabled.
    pub enabled: bool,
    /// Local listen address for Mode A (defaults to 127.0.0.1:17890 to avoid port 7897 conflict).
    pub listen_addr: String,
    /// Optional upstream HTTP proxy (e.g. "http://127.0.0.1:7897") for non-Xget passthrough traffic.
    pub passthrough_proxy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransparentConfig {
    /// Whether Mode B (Hosts + local SNI 443/80 transparent proxy) is enabled.
    pub enabled: bool,
    /// Loopback IP bound by Mode B and written to system hosts file (127.0.0.2 avoids 127.0.0.1:443 conflicts).
    pub bind_ip: String,
    /// HTTPS SNI port (default 443).
    pub https_port: u16,
    /// Optional HTTP port (default 80; set to 0 to disable plain HTTP listener).
    pub http_port: u16,
    /// Whether to automatically manage the system hosts file on start/exit.
    pub manage_hosts: bool,
    /// Optional custom hosts file path (defaults to OS hosts path).
    pub hosts_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    /// Enabled Xget platform keys. Use ["all"] to enable every built-in platform, or list specific keys.
    pub enabled_platforms: Vec<String>,
    /// Explicitly disabled platform keys (takes precedence over enabled_platforms).
    pub disabled_platforms: Vec<String>,
    /// Optional custom domain -> Xget prefix mappings (e.g. { host = "example.com", prefix = "/custom" }).
    pub custom_rules: Vec<CustomRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub host: String,
    pub prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CaConfig {
    /// Directory storing ca.crt and ca.key. Defaults to %LOCALAPPDATA%\xget-proxy\ca.
    pub dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            xget: XgetConfig::default(),
            proxy: ForwardProxyConfig::default(),
            last_proxy_enabled: false,
            transparent: TransparentConfig::default(),
            routing: RoutingConfig::default(),
            ca: CaConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

impl Default for XgetConfig {
    fn default() -> Self {
        Self {
            nodes: vec!["https://xget.xi-xu.me".to_string()],
            max_concurrency: 2,
            min_interval_ms: 300,
            max_retries: 4,
            base_backoff_ms: 1500,
            max_backoff_ms: 20_000,
            connect_timeout_secs: 15,
            request_timeout_secs: 60,
            max_retry_body_bytes: 1024 * 1024, // 1 MiB
            upstream_proxy: None,
            default_user_agent: concat!("xget-proxy/", env!("CARGO_PKG_VERSION")).to_string(),
        }
    }
}

impl Default for ForwardProxyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "127.0.0.1:17890".to_string(),
            passthrough_proxy: None,
        }
    }
}

impl Default for TransparentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_ip: if cfg!(any(target_os = "macos", target_os = "linux")) { "127.0.0.1" } else { "127.0.0.2" }.into(),
            https_port: 443,
            http_port: 80,
            manage_hosts: true,
            hosts_path: None,
        }
    }
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            enabled_platforms: vec![
                "gh".into(),
                "gh-raw".into(),
                "gist".into(),
                "gl".into(),
                "hf".into(),
                "pypi".into(),
                "pypi-files".into(),
                "npm".into(),
                "crates".into(),
                "golang".into(),
            ],
            disabled_platforms: vec![],
            custom_rules: vec![],
        }
    }
}

impl Default for CaConfig {
    fn default() -> Self {
        Self { dir: None }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
        }
    }
}

impl Config {
    pub fn default_data_dir() -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("xget-proxy")
    }

    pub fn ca_dir(&self) -> PathBuf {
        self.ca
            .dir
            .clone()
            .unwrap_or_else(|| Self::default_data_dir().join("ca"))
    }

    pub fn load_or_default(path: Option<&Path>) -> Result<(Self, Option<PathBuf>)> {
        if let Some(p) = path {
            let text = std::fs::read_to_string(p)
                .with_context(|| format!("failed to read config file {}", p.display()))?;
            let cfg: Config = toml::from_str(&text)
                .with_context(|| format!("failed to parse TOML config {}", p.display()))?;
            return Ok((cfg, Some(p.to_path_buf())));
        }

        // Auto-discover ./xget-proxy.toml or %LOCALAPPDATA%/xget-proxy/config.toml
        let candidates = [
            PathBuf::from("xget-proxy.toml"),
            Self::default_data_dir().join("config.toml"),
        ];
        for cand in candidates {
            if cand.exists() {
                let text = std::fs::read_to_string(&cand)
                    .with_context(|| format!("failed to read config file {}", cand.display()))?;
                let cfg: Config = toml::from_str(&text)
                    .with_context(|| format!("failed to parse TOML config {}", cand.display()))?;
                return Ok((cfg, Some(cand)));
            }
        }
        Ok((Config::default(), None))
    }

    pub fn render_default_toml() -> &'static str {
        include_str!("../xget-proxy.example.toml")
    }
}
