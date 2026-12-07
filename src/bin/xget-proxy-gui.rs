#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use xget_proxy::{config::Config, gui};

#[derive(Debug, Parser)]
#[command(
    name = "xget-proxy-gui",
    version,
    about = "xget-proxy desktop configuration window & system tray"
)]
struct GuiCli {
    /// Path to TOML config file (auto-discovers ./xget-proxy.toml or %LOCALAPPDATA%\xget-proxy\config.toml)
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Start minimized directly into the system tray
    #[arg(long)]
    minimized: bool,
}

fn main() -> Result<()> {
    let args = GuiCli::parse();
    #[cfg(windows)]
    match xget_proxy::elevation::relaunch_elevated(std::env::args_os().skip(1)) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(error) => {
            xget_proxy::elevation::show_elevation_error(&format!("{error:#}"));
            return Err(error);
        }
    }
    let (cfg, cfg_path) = Config::load_or_default(args.config.as_deref())?;

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("{},hyper=warn,reqwest=warn,rustls=warn", cfg.logging.level)));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    gui::run_desktop_app(cfg, cfg_path, args.minimized)
}
