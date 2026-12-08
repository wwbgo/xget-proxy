use crate::config::Config;
use crate::controller::{ProxyController, ProxyRunState};
use crate::sysproxy;
use crate::ui_server;
use anyhow::{anyhow, Result};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon as WindowIcon, Window, WindowBuilder};
use tokio::sync::watch;
use tracing::{error, info};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon as TrayIconData, TrayIconBuilder};
#[cfg(not(target_os = "macos"))]
use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};
use wry::{WebContext, WebViewBuilder};

enum UserEvent {
    #[cfg(not(target_os = "macos"))]
    TrayClick,
    MenuAction(MenuId),
    RefreshTray(Box<crate::controller::ControllerSnapshot>),
    #[cfg(target_os = "linux")]
    QuitReady,
}

/// Visual status variant for the generated 32x32 RGBA window & tray icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconState {
    Running,
    Stopped,
    Error,
}

/// Procedurally render a crisp 32x32 RGBA icon: rounded indigo-blue tile,
/// bold white "X" mark, and a status badge dot at the bottom-right corner.
pub fn render_icon_rgba(state: IconState) -> (Vec<u8>, u32, u32) {
    let size: u32 = 32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];

    let badge_rgb: (u8, u8, u8) = match state {
        IconState::Running => (16, 185, 129),  // emerald green
        IconState::Stopped => (148, 163, 184), // slate gray
        IconState::Error => (239, 68, 68),     // coral red
    };

    for y in 0..size {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;

            // Rounded rectangle background (padding 1px, corner radius 7px)
            let half = 15.0f32;
            let r = 6.5f32;
            let dx = (fx - 16.0).abs() - (half - r);
            let dy = (fy - 16.0).abs() - (half - r);
            let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - r;

            let bg_alpha = (0.5 - dist).clamp(0.0, 1.0);
            if bg_alpha <= 0.0 {
                continue;
            }

            // Subtle blue gradient
            let t = (fx + fy) / 64.0;
            let mut cr = (30.0 * (1.0 - t) + 37.0 * t).round() as f32;
            let mut cg = (58.0 * (1.0 - t) + 99.0 * t).round() as f32;
            let mut cb = (138.0 * (1.0 - t) + 235.0 * t).round() as f32;
            let mut ca = bg_alpha;

            // Bold white "X" centered slightly upper-left (14.5, 14.5)
            let cx = fx - 14.5;
            let cy = fy - 14.5;
            if cx.abs() <= 7.5 && cy.abs() <= 7.5 {
                let d1 = (cx - cy).abs() / std::f32::consts::SQRT_2;
                let d2 = (cx + cy).abs() / std::f32::consts::SQRT_2;
                let d_x = d1.min(d2) - 1.75;
                let x_alpha = (0.5 - d_x).clamp(0.0, 1.0);
                if x_alpha > 0.0 {
                    cr = cr * (1.0 - x_alpha) + 255.0 * x_alpha;
                    cg = cg * (1.0 - x_alpha) + 255.0 * x_alpha;
                    cb = cb * (1.0 - x_alpha) + 255.0 * x_alpha;
                }
            }

            // Status dot at bottom-right (24.5, 24.5) with white ring
            let bdist = (fx - 24.5).hypot(fy - 24.5);
            if bdist <= 6.8 {
                let ring_alpha = (6.8 - bdist).clamp(0.0, 1.0);
                let dot_alpha = (5.0 - bdist).clamp(0.0, 1.0);
                // White ring
                cr = cr * (1.0 - ring_alpha) + 255.0 * ring_alpha;
                cg = cg * (1.0 - ring_alpha) + 255.0 * ring_alpha;
                cb = cb * (1.0 - ring_alpha) + 255.0 * ring_alpha;
                ca = ca.max(ring_alpha);
                // Colored status center
                if dot_alpha > 0.0 {
                    cr = cr * (1.0 - dot_alpha) + (badge_rgb.0 as f32) * dot_alpha;
                    cg = cg * (1.0 - dot_alpha) + (badge_rgb.1 as f32) * dot_alpha;
                    cb = cb * (1.0 - dot_alpha) + (badge_rgb.2 as f32) * dot_alpha;
                }
            }

            rgba[idx] = cr.clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = cg.clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = cb.clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = (ca * 255.0).clamp(0.0, 255.0) as u8;
        }
    }

    (rgba, size, size)
}

fn make_tray_icon(state: IconState) -> Result<TrayIconData> {
    let (rgba, w, h) = render_icon_rgba(state);
    TrayIconData::from_rgba(rgba, w, h).map_err(|e| anyhow!("tray icon error: {}", e))
}

fn make_window_icon(state: IconState) -> Result<WindowIcon> {
    let (rgba, w, h) = render_icon_rgba(state);
    WindowIcon::from_rgba(rgba, w, h).map_err(|e| anyhow!("window icon error: {}", e))
}

fn icon_state_for(status: &ProxyRunState) -> IconState {
    match status {
        ProxyRunState::Running => IconState::Running,
        ProxyRunState::Error => IconState::Error,
        ProxyRunState::Stopped | ProxyRunState::Starting => IconState::Stopped,
    }
}

fn show_and_focus(window: &Window) {
    window.set_minimized(false);
    window.set_visible(true);
    window.set_focus();
}

pub fn run_desktop_app(
    cfg: Config,
    loaded_path: Option<PathBuf>,
    start_minimized: bool,
) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let controller = ProxyController::new(cfg, loaded_path)?;

    // Start only the control UI. The proxy is started explicitly by the user.
    let (ui_shutdown_tx, ui_shutdown_rx) = watch::channel(false);
    let ui_handle = rt.block_on(async {
        let h = ui_server::start_ui_server(controller.clone(), ui_shutdown_rx).await?;
        Ok::<_, anyhow::Error>(h)
    })?;

    let ui_url = format!("http://{}/", ui_handle.addr);
    info!(url = %ui_url, "Desktop UI server listening");

    // Create event loop + proxy for waking UI thread from tray/background tasks
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let el_proxy = event_loop.create_proxy();

    #[cfg(target_os = "linux")]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let (mut interrupt, mut terminate) = {
            let _runtime = rt.enter();
            (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?)
        };
        let controller = controller.clone();
        let proxy = el_proxy.clone();
        rt.spawn(async move {
            loop {
                tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
                match controller.shutdown_all().await {
                    Ok(()) => {
                        let _ = proxy.send_event(UserEvent::QuitReady);
                        break;
                    }
                    Err(error) => error!(%error, "Could not restore system settings; GUI remains running"),
                }
            }
        });
    }

    // Forward tray clicks and menu actions into tao event loop
    #[cfg(not(target_os = "macos"))]
    {
        let proxy = el_proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = proxy.send_event(UserEvent::TrayClick);
            }
        }));
    }
    {
        let proxy = el_proxy.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            let _ = proxy.send_event(UserEvent::MenuAction(event.id));
        })));
    }

    // Background watcher to keep tray tooltip / status dot / menu live-updated
    {
        let proxy = el_proxy.clone();
        let mut rx = controller.subscribe_changes();
        let controller = controller.clone();
        let mut stop_rx = ui_shutdown_tx.subscribe();
        rt.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = rx.changed() => {}
                    _ = ticker.tick() => {}
                }
                let controller = controller.clone();
                if let Ok(snapshot) = tokio::task::spawn_blocking(move || controller.snapshot()).await {
                    if proxy.send_event(UserEvent::RefreshTray(Box::new(snapshot))).is_err() {
                        break;
                    }
                }
            }
        });
    }

    // Build native tray context menu
    let mi_show = MenuItem::new("显示 / 隐藏配置窗口", true, None);
    let mi_status = MenuItem::new("状态: 初始化中...", false, None);
    let mi_toggle = MenuItem::new("停止代理", true, None);
    let mi_restart = MenuItem::new("重启代理", true, None);
    let mi_sysproxy = CheckMenuItem::new("系统代理 (PAC)", true, false, None);
    let mi_pac_cleanup = MenuItem::new("清理托管 PAC", false, None);
    let mi_copy_env = MenuItem::new(if cfg!(windows) { "复制 PowerShell 代理命令" } else { "复制终端代理命令" }, true, None);
    let mi_install_ca = MenuItem::new("一键安装 Root CA 证书", true, None);
    let mi_open_cfg = MenuItem::new("打开配置文件", true, None);
    let mi_open_dir = MenuItem::new("打开数据目录", true, None);
    let mi_quit = MenuItem::new("退出 xget-proxy", true, None);

    #[cfg(target_os = "macos")]
    let (app_menu, app_quit_id) = {
        use tray_icon::menu::{accelerator::{Accelerator, Code, Modifiers}, Submenu};
        let app_menu = Menu::new();
        let submenu = Submenu::new("xget-proxy", true);
        let quit = MenuItem::new("退出 xget-proxy", true,
            Some(Accelerator::new(Modifiers::META, Code::KeyQ)));
        submenu.append(&quit)?;
        app_menu.append(&submenu)?;
        (app_menu, quit.id().clone())
    };

    let tray_menu = Menu::new();
    let _ = tray_menu.append_items(&[
        &mi_show,
        &mi_status,
        &PredefinedMenuItem::separator(),
        &mi_toggle,
        &mi_sysproxy,
        &mi_pac_cleanup,
        &PredefinedMenuItem::separator(),
        &mi_copy_env,
        &mi_install_ca,
        &mi_open_cfg,
        &mi_open_dir,
        &PredefinedMenuItem::separator(),
        &mi_quit,
    ]);

    let initial_snap = controller.snapshot();
    let mut current_icon_state = icon_state_for(&initial_snap.status);
    sync_tray_items(
        &initial_snap,
        &tray_menu,
        &mi_status,
        &mi_toggle,
        &mi_restart,
        &mi_sysproxy,
        &mi_install_ca,
    );

    mi_pac_cleanup.set_enabled(initial_snap.sysproxy_pac_cleanup_pending && !initial_snap.sysproxy_pac_managed);
    let tray_builder = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu.clone()))
        .with_tooltip(format_tooltip(&initial_snap))
        .with_icon(make_tray_icon(current_icon_state)?);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let mut tray_icon = Some(tray_builder.build()
        .map_err(|e| anyhow!("failed to create system tray icon: {}", e))?);
    #[cfg(target_os = "linux")]
    let mut tray_icon = match crate::linux::tray_host_available()
        .and_then(|()| tray_builder.build().map_err(|e| anyhow!(e.to_string())))
    {
        Ok(tray) => Some(tray),
        Err(error) => {
            tracing::warn!(%error, "no desktop tray; keeping the configuration window available");
            None
        }
    };
    #[cfg(target_os = "linux")]
    let start_minimized = start_minimized && tray_icon.is_some();
    #[cfg(target_os = "macos")]
    let mut tray_icon = None;
    #[cfg(target_os = "macos")]
    let mut tray_builder = Some(tray_builder);

    // Create desktop configuration window
    let window = WindowBuilder::new()
        .with_title("xget-proxy — 本地加速代理配置")
        .with_inner_size(LogicalSize::new(860.0, 700.0))
        .with_min_inner_size(LogicalSize::new(660.0, 520.0))
        .with_visible(!start_minimized)
        .with_window_icon(make_window_icon(current_icon_state).ok())
        .build(&event_loop)
        .map_err(|e| anyhow!("failed to create desktop window: {}", e))?;

    let webview_dir = Config::default_data_dir().join(if cfg!(windows) { "webview2" } else { "webview" });
    let _ = std::fs::create_dir_all(&webview_dir);
    let mut web_context = WebContext::new(Some(webview_dir));
    let initialization_script = ui_handle.initialization_script();
    #[cfg(target_os = "linux")]
    let initialization_script = format!(
        "{initialization_script}\nwindow.__xgetTrayUnavailable = {};",
        tray_icon.is_none(),
    );
    let webview_builder = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_initialization_script(initialization_script)
        .with_navigation_handler(move |url| ui_handle.allows_navigation(&url))
        .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
        .with_url(&ui_url);
    #[cfg(target_os = "linux")]
    let webview = {
        use tao::platform::unix::WindowExtUnix;
        use wry::WebViewBuilderExtUnix;
        let container = window.default_vbox().ok_or_else(|| anyhow!("missing GTK window container"))?;
        webview_builder.build_gtk(container)
    };
    #[cfg(not(target_os = "linux"))]
    let webview = webview_builder.build(&window);
    let _webview = webview.map_err(|e| anyhow!("failed to initialize desktop webview: {}", e))?;

    // Keep track of menu IDs
    let id_show = mi_show.id().clone();
    let id_toggle = mi_toggle.id().clone();
    let id_restart = mi_restart.id().clone();
    let id_sysproxy = mi_sysproxy.id().clone();
    let id_pac_cleanup = mi_pac_cleanup.id().clone();
    let id_copy_env = mi_copy_env.id().clone();
    let id_install_ca = mi_install_ca.id().clone();
    let id_open_cfg = mi_open_cfg.id().clone();
    let id_open_dir = mi_open_dir.id().clone();
    let id_quit = mi_quit.id().clone();

    #[cfg(target_os = "macos")]
    let mut shut_down = false;
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        let quit = match &event {
            #[cfg(target_os = "linux")]
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => tray_icon.is_none(),
            Event::UserEvent(UserEvent::MenuAction(id)) => {
                #[cfg(target_os = "macos")]
                let app_quit = id == &app_quit_id;
                #[cfg(not(target_os = "macos"))]
                let app_quit = false;
                id == &id_quit || app_quit
            }
            _ => false,
        };
        if quit {
            #[cfg(target_os = "linux")]
            {
                let ctrl = controller.clone();
                let proxy = el_proxy.clone();
                rt.spawn(async move {
                    if let Err(e) = ctrl.shutdown_all().await {
                        error!(error = %e, "could not restore system settings before quitting");
                    } else {
                        let _ = proxy.send_event(UserEvent::QuitReady);
                    }
                });
            }
            #[cfg(not(target_os = "linux"))]
            shutdown_desktop(&rt, &controller, &ui_shutdown_tx, &window, || {
                #[cfg(target_os = "macos")]
                { shut_down = true; }
                tray_icon.take();
                *control_flow = ControlFlow::Exit;
            });
            return;
        }

        match event {
            #[cfg(target_os = "macos")]
            Event::NewEvents(tao::event::StartCause::Init) => {
                app_menu.init_for_nsapp();
                if let Some(builder) = tray_builder.take() {
                    match builder.build() {
                        Ok(tray) => tray_icon = Some(tray),
                        Err(e) => {
                            controller.report_system_error(format!("无法创建菜单栏图标：{e}"));
                            show_and_focus(&window);
                        }
                    }
                }
            }
            #[cfg(target_os = "macos")]
            Event::Reopen { has_visible_windows: false, .. } => show_and_focus(&window),
            #[cfg(target_os = "macos")]
            Event::LoopDestroyed if !shut_down => {
                if let Err(e) = rt.block_on(controller.shutdown_all()) {
                    error!(error = %e, "macOS terminated before system settings could be restored");
                }
                let _ = ui_shutdown_tx.send(true);
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                window.set_visible(false);
            }
            #[cfg(not(target_os = "macos"))]
            Event::UserEvent(UserEvent::TrayClick) => {
                if window.is_visible() && !window.is_minimized() {
                    window.set_visible(false);
                } else {
                    show_and_focus(&window);
                }
            }
            #[cfg(target_os = "linux")]
            Event::UserEvent(UserEvent::QuitReady) => {
                tray_icon.take();
                let _ = ui_shutdown_tx.send(true);
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::RefreshTray(snap)) => {
                sync_tray_items(
                    &snap,
                    &tray_menu,
                    &mi_status,
                    &mi_toggle,
                    &mi_restart,
                    &mi_sysproxy,
                    &mi_install_ca,
                );
                mi_pac_cleanup.set_enabled(snap.sysproxy_pac_cleanup_pending && !snap.sysproxy_pac_managed);
                if let Some(ref tray) = tray_icon {
                    let _ = tray.set_tooltip(Some(format_tooltip(&snap)));
                    let next_state = icon_state_for(&snap.status);
                    if next_state != current_icon_state {
                        current_icon_state = next_state;
                        if let Ok(ic) = make_tray_icon(next_state) {
                            let _ = tray.set_icon(Some(ic));
                        }
                        window.set_window_icon(make_window_icon(next_state).ok());
                    }
                }
            }
            Event::UserEvent(UserEvent::MenuAction(id)) => {
                if id == id_show {
                    if window.is_visible() && !window.is_minimized() {
                        window.set_visible(false);
                    } else {
                        show_and_focus(&window);
                    }
                } else if id == id_toggle {
                    let ctrl = controller.clone();
                    rt.spawn(async move {
                        let res = if ctrl.is_running() {
                            ctrl.stop().await
                        } else {
                            ctrl.start().await
                        };
                        if let Err(e) = res {
                            error!(error = %e, "tray toggle proxy failed");
                        }
                    });
                } else if id == id_restart {
                    let ctrl = controller.clone();
                    rt.spawn(async move {
                        if let Err(e) = ctrl.restart_if_running().await {
                            error!(error = %e, "tray restart proxy failed");
                        }
                    });
                } else if id == id_sysproxy || id == id_pac_cleanup {
                    let ctrl = controller.clone();
                    let force_cleanup = id == id_pac_cleanup;
                    rt.spawn_blocking(move || {
                        if let Err(e) = ctrl.set_sysproxy_pac(!force_cleanup && !ctrl.is_sysproxy_pac_managed()) {
                            error!(error = %e, "tray toggle system PAC failed");
                            ctrl.report_system_error(format!("系统 PAC 设置失败：{e:#}"));
                        }
                    });
                } else if id == id_copy_env {
                    let cmd = controller.ps_env_command();
                    if let Err(e) = sysproxy::copy_to_clipboard(&cmd) {
                        error!(error = %e, "copy to clipboard failed");
                    }
                } else if id == id_install_ca {
                    let ctrl = controller.clone();
                    rt.spawn_blocking(move || {
                        if let Err(e) = ctrl.install_ca(false) {
                            error!(error = %e, "tray install CA failed");
                        }
                    });
                } else if id == id_open_cfg {
                    if let Ok(p) = controller.ensure_config_file_exists() {
                        let _ = sysproxy::open_in_shell(&p);
                    }
                } else if id == id_open_dir {
                    let dir = Config::default_data_dir();
                    let _ = std::fs::create_dir_all(&dir);
                    let _ = sysproxy::open_in_shell(&dir);
                }
            }
            _ => {}
        }
    });
}

#[cfg(not(target_os = "linux"))]
fn shutdown_desktop(
    rt: &tokio::runtime::Runtime,
    controller: &Arc<ProxyController>,
    ui_shutdown_tx: &watch::Sender<bool>,
    window: &Window,
    on_success: impl FnOnce(),
) {
    match rt.block_on(controller.shutdown_all()) {
        Ok(()) => {
            let _ = ui_shutdown_tx.send(true);
            on_success();
        }
        Err(e) => {
            error!(error = %e, "could not stop proxy before exiting");
            show_and_focus(window);
        }
    }
}

fn format_tooltip(snap: &crate::controller::ControllerSnapshot) -> String {
    match snap.status {
        ProxyRunState::Running => {
            let addr = snap
                .mode_a_addr
                .as_deref()
                .or(snap.mode_b_addr.as_deref())
                .unwrap_or(&snap.config.proxy.listen_addr);
            format!(
                "xget-proxy - 运行中 ({}) | Xget: {} / 总计: {}",
                addr, snap.stats.requests_xget, snap.stats.requests_total
            )
        }
        ProxyRunState::Starting => "xget-proxy - 启动中...".to_string(),
        ProxyRunState::Error => "xget-proxy - 启动失败（点击查看详情）".to_string(),
        ProxyRunState::Stopped => "xget-proxy - 已停止".to_string(),
    }
}

fn sync_tray_items(
    snap: &crate::controller::ControllerSnapshot,
    menu: &Menu,
    mi_status: &MenuItem,
    mi_toggle: &MenuItem,
    mi_restart: &MenuItem,
    mi_sysproxy: &CheckMenuItem,
    mi_install_ca: &MenuItem,
) {
    match snap.status {
        ProxyRunState::Running => {
            let addr = snap
                .mode_a_addr
                .as_deref()
                .or(snap.mode_b_addr.as_deref())
                .unwrap_or(&snap.config.proxy.listen_addr);
            mi_status.set_text(format!(
                "状态: 运行中 ({}) · Xget {}",
                addr, snap.stats.requests_xget
            ));
            mi_toggle.set_text("停止代理");
        }
        ProxyRunState::Starting => {
            mi_status.set_text("状态: 启动中...");
            mi_toggle.set_text("停止代理");
        }
        ProxyRunState::Error => {
            mi_status.set_text("状态: 启动失败（打开窗口查看）");
            mi_toggle.set_text("重新启动代理");
        }
        ProxyRunState::Stopped => {
            mi_status.set_text("状态: 已停止");
            mi_toggle.set_text("启动代理");
        }
    }

    let items = menu.items();
    let restart_visible = items.iter().any(|item| item.id() == mi_restart.id());
    let result = match (snap.status == ProxyRunState::Running, restart_visible) {
        (true, false) => match items.iter().position(|item| item.id() == mi_toggle.id()) {
            Some(toggle_pos) => menu.insert(mi_restart, toggle_pos + 1),
            None => Ok(()),
        },
        (false, true) => menu.remove(mi_restart),
        _ => Ok(()),
    };
    if let Err(e) = result {
        error!(error = %e, "could not update tray restart item");
    }

    mi_sysproxy.set_checked(snap.sysproxy_pac_managed);
    mi_sysproxy.set_enabled(snap.sysproxy_pac_managed || snap.mode_a_addr.is_some());

    let ca_ok = snap.ca_installed_user || snap.ca_installed_machine;
    mi_install_ca.set_text(if ca_ok {
        "Root CA 证书: 已安装（点击重装）"
    } else {
        "一键安装 Root CA 证书"
    });
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use tray_icon::menu::ContextMenu;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetMenuItemCount, GetMenuStringW, HMENU, MF_BYPOSITION,
    };

    #[tokio::test]
    async fn native_tray_only_shows_restart_while_the_proxy_runs() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("xget-tray-{}", rand::random::<u64>()));
        let mut cfg = Config::default();
        cfg.ca.dir = Some(dir.join("ca"));
        cfg.proxy.listen_addr = "127.0.0.1:0".into();
        let controller = ProxyController::new(cfg, Some(dir.join("config.toml"))).unwrap();

        let menu = Menu::new();
        let status = MenuItem::new("状态", false, None);
        let toggle = MenuItem::new("启停", true, None);
        let restart = MenuItem::new("重启代理", true, None);
        let pac = CheckMenuItem::new("PAC", true, false, None);
        let install_ca = MenuItem::new("证书", true, None);
        menu.append_items(&[&status, &toggle, &restart, &pac, &install_ca])
            .unwrap();
        let popup = menu.clone();
        let refresh = || {
            sync_tray_items(
                &controller.snapshot(),
                &menu,
                &status,
                &toggle,
                &restart,
                &pac,
                &install_ca,
            );
        };
        let labels = || {
            let handle = popup.hpopupmenu() as HMENU;
            let count = unsafe { GetMenuItemCount(handle) };
            assert!(count > 0);
            (1..count)
                .map(|i| {
                    let mut text = [0_u16; 256];
                    let len = unsafe {
                        GetMenuStringW(
                            handle,
                            i as u32,
                            text.as_mut_ptr(),
                            text.len() as i32,
                            MF_BYPOSITION,
                        )
                    };
                    assert!(len > 0);
                    String::from_utf16(&text[..len as usize]).unwrap()
                })
                .collect::<Vec<_>>()
        };

        refresh();
        assert_eq!(&labels()[..2], ["启动代理", "PAC"]);
        controller.start().await.unwrap();
        refresh();
        refresh();
        let running_labels = labels();
        assert_eq!(running_labels.len(), 4);
        assert_eq!(&running_labels[..3], ["停止代理", "重启代理", "PAC"]);
        let address = controller.snapshot().mode_a_addr;
        let changes = controller.subscribe_changes();
        controller.restart_if_running().await.unwrap();
        assert!(changes.has_changed().unwrap());
        assert_eq!(controller.status(), ProxyRunState::Running);
        assert_eq!(controller.snapshot().mode_a_addr, address);
        controller.stop().await.unwrap();
        controller.restart_if_running().await.unwrap();
        assert_eq!(controller.status(), ProxyRunState::Stopped);
        refresh();
        assert_eq!(&labels()[..2], ["启动代理", "PAC"]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
