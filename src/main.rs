use xget_proxy::{ca, cli, config, gui, hosts, proxy_http, proxy_transparent, router, stats, upstream};

use anyhow::{anyhow, Context, Result};
use ca::CertAuthority;
use clap::Parser;
use cli::{CaCommand, Cli, Command, ConfigCommand, HostsCommand, RunOpts};
use config::Config;
use hosts::{clean_hosts_file, default_hosts_path, read_managed_entries, HostsGuard};
use router::{builtin_catalog, Router};
use stats::ProxyStats;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use upstream::UpstreamEngine;

fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(result) = ca::linux_ca_helper()
        .or_else(hosts::linux_hosts_helper)
        .or_else(xget_proxy::linux::authorized_listener_helper)
    {
        return result;
    }
    // Install rustls ring crypto provider globally before any TLS operations
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    #[cfg(windows)]
    if matches!(cli.command, Some(Command::Gui { .. })) {
        use xget_proxy::elevation;
        match elevation::relaunch_elevated(std::env::args_os().skip(1)) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) => {
                elevation::show_elevation_error(&format!("{error:#}"));
                return Err(error);
            }
        }
    }
    let (mut cfg, cfg_path) = Config::load_or_default(cli.config.as_deref())?;

    let log_level = cli
        .log_level
        .clone()
        .unwrap_or_else(|| cfg.logging.level.clone());
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("{},hyper=warn,reqwest=warn,rustls=warn", log_level)));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    match cli.command {
        None => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(run_server(cfg, cfg_path, cli.run_opts)),
        Some(Command::Run(opts)) => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(run_server(cfg, cfg_path, opts)),
        Some(Command::Gui { minimized }) => gui::run_desktop_app(cfg, cfg_path, minimized),
        Some(Command::Ca { action }) => handle_ca_command(&cfg, action),
        Some(Command::Hosts { action }) => handle_hosts_command(&cfg, action),
        Some(Command::Config { action }) => handle_config_command(action),
        Some(Command::Platforms) => {
            if let Some(p) = cli.run_opts.platforms {
                cfg.routing.enabled_platforms = p;
            }
            handle_platforms_command(&cfg);
            Ok(())
        }
        Some(Command::Rewrite { url }) => {
            if let Some(n) = cli.run_opts.node {
                cfg.xget.nodes = n;
            }
            if let Some(p) = cli.run_opts.platforms {
                cfg.routing.enabled_platforms = p;
            }
            handle_rewrite_command(&cfg, &url)
        }
    }
}

fn handle_ca_command(cfg: &Config, action: CaCommand) -> Result<()> {
    let ca_dir = cfg.ca_dir();
    match action {
        CaCommand::Init { force } => {
            let ca = if force {
                ca::rotate_root_ca(&ca_dir)?
            } else {
                CertAuthority::load_or_create(&ca_dir)?
            };
            println!("Root CA ready:");
            println!("  Cert:        {}", ca.cert_path().display());
            println!("  Fingerprint: {}", ca.sha256_fingerprint());
        }
        CaCommand::Install { machine } => {
            let ca = CertAuthority::load_or_create(&ca_dir)?;
            let out = ca::install_root_ca(&ca.cert_path(), machine)?;
            println!("Installed Root CA into {}.", ca::trust_store_name(machine));
            if !out.trim().is_empty() {
                println!("{}", out.trim());
            }
            println!();
            println!(
                "{}",
                ca::format_client_setup_hints(&ca.cert_path(), &cfg.proxy.listen_addr)
            );
        }
        CaCommand::Uninstall { machine } => {
            match ca::uninstall_root_ca(&CertAuthority::cert_path_in(&ca_dir), machine)? {
                Some(out) => {
                    println!("Removed Root CA from {}.", ca::trust_store_name(machine));
                    if !out.trim().is_empty() { println!("{}", out.trim()); }
                }
                None => println!("Local Root CA was not found in {}.", ca::trust_store_name(machine)),
            }
        }
        CaCommand::Status => {
            let cert_path = CertAuthority::cert_path_in(&ca_dir);
            let key_path = CertAuthority::key_path_in(&ca_dir);
            println!("CA directory: {}", ca_dir.display());
            if cert_path.exists() && key_path.exists() {
                let ca = CertAuthority::load(&ca_dir)?;
                println!("  Cert file:         {} (exists)", cert_path.display());
                println!("  SHA-256:           {}", ca.sha256_fingerprint());
                for machine in [false, true] {
                    let status = match ca::root_ca_status(&cert_path, machine) {
                        Ok(true) => "INSTALLED".to_owned(),
                        Ok(false) => "not installed".to_owned(),
                        Err(error) => format!("could not verify: {error:#}"),
                    };
                    println!("  {}: {status}", ca::trust_store_name(machine));
                }
            } else {
                println!("  Status: not initialized (run `xget-proxy ca install`)");
            }
        }
        CaCommand::Env => {
            let cert_path = CertAuthority::cert_path_in(&ca_dir);
            println!(
                "{}",
                ca::format_client_setup_hints(&cert_path, &cfg.proxy.listen_addr)
            );
        }
    }
    Ok(())
}

fn handle_hosts_command(cfg: &Config, action: HostsCommand) -> Result<()> {
    let hosts_path = cfg
        .transparent
        .hosts_path
        .clone()
        .unwrap_or_else(default_hosts_path);
    match action {
        HostsCommand::Status => {
            let entries = read_managed_entries(&hosts_path)?;
            println!("Hosts file: {}", hosts_path.display());
            if entries.is_empty() {
                println!("  No managed xget-proxy entries active.");
            } else {
                println!("  Active managed entries ({}):", entries.len());
                for e in entries {
                    println!("    {}", e);
                }
            }
        }
        HostsCommand::Clean => {
            if clean_hosts_file(&hosts_path)? {
                println!("Cleaned managed xget-proxy entries from {}.", hosts_path.display());
            } else {
                println!("No managed xget-proxy entries found in {}.", hosts_path.display());
            }
        }
    }
    Ok(())
}

fn handle_config_command(action: ConfigCommand) -> Result<()> {
    match action {
        ConfigCommand::Init { output, force } => {
            if output.exists() && !force {
                return Err(anyhow!(
                    "{} already exists (pass --force to overwrite)",
                    output.display()
                ));
            }
            if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&output, Config::render_default_toml())
                .with_context(|| format!("failed to write {}", output.display()))?;
            println!("Wrote default config to {}", output.display());
        }
    }
    Ok(())
}

fn handle_platforms_command(cfg: &Config) {
    let router = Router::from_config(&cfg.routing, &cfg.xget.nodes);
    let active_keys: HashSet<&str> = router.active_specs().iter().map(|s| s.key.as_str()).collect();
    println!(
        "{:<18} {:<10} {:<8} {:<38} {}",
        "KEY", "CATEGORY", "ENABLED", "HOST", "XGET PREFIX"
    );
    println!("{}", "-".repeat(92));
    for spec in builtin_catalog() {
        let on = if active_keys.contains(spec.key.as_str()) {
            "yes"
        } else {
            "no"
        };
        println!(
            "{:<18} {:<10} {:<8} {:<38} {}",
            spec.key, spec.category, on, spec.host, spec.prefix
        );
    }
}

fn handle_rewrite_command(cfg: &Config, url: &str) -> Result<()> {
    let router = Router::from_config(&cfg.routing, &cfg.xget.nodes);
    let node = cfg
        .xget
        .nodes
        .first()
        .map(|s| s.as_str())
        .unwrap_or("https://xget.xi-xu.me");
    match router.rewrite_url(url, node) {
        Some((m, target)) => {
            println!("Matched platform: {}", m.platform_key);
            println!("Original URL:     {}", url);
            println!("Xget URL:         {}", target);
        }
        None => {
            println!("No active Xget platform matched URL: {}", url);
            println!("(In Mode A this request would pass through directly without TLS MITM.)");
        }
    }
    Ok(())
}

async fn run_server(
    mut cfg: Config,
    cfg_path: Option<std::path::PathBuf>,
    opts: RunOpts,
) -> Result<()> {
    // Apply CLI overrides
    if let Some(listen) = opts.listen {
        cfg.proxy.listen_addr = listen;
    }
    if opts.hosts {
        cfg.transparent.enabled = true;
    }
    if opts.hosts_only {
        cfg.transparent.enabled = true;
        cfg.proxy.enabled = false;
    }
    if let Some(ip) = opts.bind_ip {
        cfg.transparent.bind_ip = ip;
    }
    if let Some(nodes) = opts.node {
        cfg.xget.nodes = nodes;
    }
    if let Some(platforms) = opts.platforms {
        cfg.routing.enabled_platforms = platforms;
    }
    if let Some(pp) = opts.passthrough_proxy {
        cfg.proxy.passthrough_proxy = Some(pp);
    }

    if !cfg.proxy.enabled && !cfg.transparent.enabled {
        return Err(anyhow!(
            "both Mode A (proxy.enabled) and Mode B (transparent.enabled) are disabled"
        ));
    }

    if let Some(p) = cfg_path {
        info!(config = %p.display(), "loaded configuration");
    } else {
        info!("using built-in default configuration");
    }

    let ca_dir = cfg.ca_dir();
    let ca = Arc::new(CertAuthority::load_or_create(&ca_dir)?);
    if cfg!(any(windows, target_os = "macos"))
        && !ca::is_root_ca_installed(&ca.cert_path(), false)
        && !ca::is_root_ca_installed(&ca.cert_path(), true)
    {
        warn!(
            cert = %ca.cert_path().display(),
            "Local Root CA is not trusted by the OS. Run `xget-proxy ca install` before using the HTTPS proxy."
        );
    }

    let router = Arc::new(Router::from_config(&cfg.routing, &cfg.xget.nodes));
    let stats = Arc::new(ProxyStats::default());
    let engine = Arc::new(UpstreamEngine::new_with_options(
        cfg.xget.clone(),
        router.clone(),
        stats,
        Arc::new(xget_proxy::history::HistoryStore::default()),
        cfg.proxy.passthrough_proxy.clone(),
    )?);

    info!(
        nodes = ?cfg.xget.nodes,
        max_concurrency = cfg.xget.max_concurrency,
        min_interval_ms = cfg.xget.min_interval_ms,
        hosts = ?router.active_hosts(),
        "xget-proxy initialized"
    );

    // Bind listeners BEFORE touching hosts file so bind errors leave hosts untouched
    let mode_a = if cfg.proxy.enabled {
        Some(proxy_http::bind_forward_proxy(cfg.proxy.clone(), engine.clone(), ca.clone()).await?)
    } else {
        None
    };

    let mode_b = if cfg.transparent.enabled {
        Some(proxy_transparent::bind_transparent_proxy(&cfg.transparent).await?)
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (signal_tx, mut signal_rx) = tokio::sync::mpsc::channel(1);
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // Register before modifying hosts, including while an authorization prompt is open.
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::spawn(async move {
            loop {
                tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
                if signal_tx.is_closed() { break; }
                let _ = signal_tx.try_send(());
            }
        });
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            if signal_tx.is_closed() { break; }
            let _ = signal_tx.try_send(());
        }
    });

    // Install managed hosts entries only after Mode B sockets are successfully bound
    let mut hosts_guard = if cfg.transparent.enabled && cfg.transparent.manage_hosts {
        let hosts_path = cfg
            .transparent
            .hosts_path
            .clone()
            .unwrap_or_else(default_hosts_path);
        let active_hosts = router.active_hosts();
        Some(HostsGuard::install(
            hosts_path,
            &cfg.transparent.bind_ip,
            &active_hosts,
        )?)
    } else {
        None
    };

    if let Some((_, ref state)) = mode_a {
        info!(
            "Mode A ready: HTTPS_PROXY=http://{}  |  PAC=http://{}/proxy.pac  |  Status=http://{}/_xget/status",
            state.bound_addr, state.bound_addr, state.bound_addr
        );
    }
    if let Some(ref listeners) = mode_b {
        info!(
            "Mode B ready: transparent SNI on {} (zero proxy env needed for {} intercepted hosts)",
            listeners.https_addr,
            router.active_hosts().len()
        );
    }

    let mut server = tokio::spawn(async move { match (mode_a, mode_b) {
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
    }});
    let res = loop {
        tokio::select! {
            result = &mut server => break result.context("proxy server task failed")?,
            Some(()) = signal_rx.recv() => {
                info!("received shutdown signal; restoring state");
                let (guard, cleanup) = tokio::task::spawn_blocking(move || {
                    let result = hosts_guard.as_mut().map_or(Ok(()), HostsGuard::restore_now);
                    (hosts_guard, result)
                }).await.context("hosts cleanup task failed")?;
                hosts_guard = guard;
                if let Err(error) = cleanup {
                    warn!(error = %format_args!("{error:#}"), "Hosts cleanup failed; proxy remains running. Fix the issue and send another shutdown signal to retry.");
                    continue;
                }
                let _ = shutdown_tx.send(true);
                break server.await.context("proxy server task failed")?;
            }
        }
    };

    if let Some(ref mut guard) = hosts_guard {
        if let Err(cleanup) = guard.restore_now() {
            return match res {
                Ok(()) => Err(cleanup.context("恢复 hosts 失败")),
                Err(server) => Err(server.context(format!("恢复 hosts 失败：{cleanup:#}"))),
            };
        }
    }
    res
}
