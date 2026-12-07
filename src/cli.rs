use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "xget-proxy",
    version,
    about = "Local transparent proxy (Mode A Forward MITM + Mode B Hosts/SNI) backed by Xget"
)]
pub struct Cli {
    /// Path to TOML config file (auto-discovers ./xget-proxy.toml if omitted)
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    /// Override log level (error, warn, info, debug, trace)
    #[arg(long, global = true)]
    pub log_level: Option<String>,

    #[command(flatten)]
    pub run_opts: RunOpts,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Args, Clone, Default)]
pub struct RunOpts {
    /// Override Mode A forward proxy listen address (e.g. 127.0.0.1:17890)
    #[arg(long)]
    pub listen: Option<String>,

    /// Enable Mode B (Hosts + local 443/80 SNI transparent proxy; requires Admin) alongside Mode A
    #[arg(long)]
    pub hosts: bool,

    /// Run ONLY Mode B (Hosts + local 443/80 SNI transparent proxy; disables Mode A)
    #[arg(long)]
    pub hosts_only: bool,

    /// Override Mode B bind IP (default 127.0.0.1 on macOS, 127.0.0.2 on Windows)
    #[arg(long)]
    pub bind_ip: Option<String>,

    /// Override Xget upstream node(s), comma-separated (e.g. https://xget.xi-xu.me)
    #[arg(long, value_delimiter = ',')]
    pub node: Option<Vec<String>>,

    /// Override enabled platform keys, comma-separated (or "all")
    #[arg(long, value_delimiter = ',')]
    pub platforms: Option<Vec<String>>,

    /// Optional passthrough HTTP proxy for non-Xget traffic in Mode A (e.g. http://127.0.0.1:7897)
    #[arg(long)]
    pub passthrough_proxy: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the proxy server (default when no subcommand is given)
    Run(RunOpts),
    /// Launch the desktop configuration window and system tray / menu bar icon
    Gui {
        /// Start minimized directly into the system tray
        #[arg(long)]
        minimized: bool,
    },
    /// Manage the local self-signed Root CA certificate
    Ca {
        #[command(subcommand)]
        action: CaCommand,
    },
    /// Inspect or clean managed system hosts file entries
    Hosts {
        #[command(subcommand)]
        action: HostsCommand,
    },
    /// Generate a commented default configuration file
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// List all built-in Xget platforms and whether they are currently enabled
    Platforms,
    /// Dry-run URL rewriting against the active routing table
    Rewrite {
        /// Original URL to test (e.g. https://github.com/xixu-me/xget)
        url: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum CaCommand {
    /// Generate Root CA certificate and private key if not already present
    Init {
        /// Overwrite existing Root CA (requires reinstalling into OS trust store)
        #[arg(long)]
        force: bool,
    },
    /// Generate (if needed) and import Root CA into the OS trust store
    Install {
        /// Use system-wide trust instead of user trust (requires administrator authorization)
        #[arg(long)]
        machine: bool,
    },
    /// Remove Root CA from the OS trust store
    Uninstall {
        /// Remove from system-wide trust (requires administrator authorization)
        #[arg(long)]
        machine: bool,
    },
    /// Show Root CA path, SHA-256 fingerprint, and OS trust store status
    Status,
    /// Print ready-to-paste setup commands for Git, Node.js, Python, curl, and your shell
    Env,
}

#[derive(Debug, Subcommand)]
pub enum HostsCommand {
    /// Show managed xget-proxy entries currently in the hosts file
    Status,
    /// Remove any leftover managed xget-proxy entries from the hosts file
    Clean,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Write default commented configuration file
    Init {
        /// Destination path (defaults to ./xget-proxy.toml)
        #[arg(short, long, default_value = "xget-proxy.toml")]
        output: PathBuf,
        /// Overwrite if destination already exists
        #[arg(long)]
        force: bool,
    },
}
