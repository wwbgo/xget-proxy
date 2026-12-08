#![cfg(target_os = "linux")]

use xget_proxy::linux::{clipboard_program, gnome_session_available, shell_quote};

#[test]
fn pac_without_gnome_session_explains_how_to_enable_it() {
    // The child has no session bus or settings database to mutate.
    if std::env::var_os("XGET_TEST_NO_GNOME_CHILD").is_some() {
        let error = xget_proxy::sysproxy::SysProxyManager::default()
            .enable_pac("http://127.0.0.1:17890/proxy.pac")
            .unwrap_err();
        assert!(format!("{error:#}").contains("GNOME session"), "{error:#}");
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "pac_without_gnome_session_explains_how_to_enable_it",
        ])
        .env("XGET_TEST_NO_GNOME_CHILD", "1")
        .env_remove("XDG_CURRENT_DESKTOP")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn gnome_pac_preserves_manual_settings_and_external_changes() {
    use std::process::Command;
    const CHILD: &str = "XGET_TEST_PRIVATE_GSETTINGS";
    const OURS: &str = "http://127.0.0.1:17890/proxy.pac";
    const SCHEMA: &str = "org.gnome.system.proxy";
    const HTTP: &str = "org.gnome.system.proxy.http";

    if std::env::var_os(CHILD).is_none() {
        let dir = std::env::temp_dir().join(format!("xget-gsettings-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        // GLib's keyfile backend exercises real gsettings without starting dconf or
        // accessing the desktop user's D-Bus session or settings database.
        let output = Command::new("/usr/bin/timeout")
            .args(["--kill-after=1s", "30s"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gnome_pac_preserves_manual_settings_and_external_changes",
            ])
            .env(CHILD, &dir)
            .env("HOME", &dir)
            .env("XDG_CONFIG_HOME", &dir)
            .env("GSETTINGS_BACKEND", "keyfile")
            .env("XDG_CURRENT_DESKTOP", "ubuntu:GNOME")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/nonexistent/xget-test-bus",
            )
            .output();
        std::fs::remove_dir_all(dir).unwrap();
        let output = output.expect("start isolated gsettings test");
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let isolated = std::env::var_os(CHILD).unwrap();
    assert_eq!(
        std::env::var_os("XDG_CONFIG_HOME").as_ref(),
        Some(&isolated)
    );
    assert_eq!(std::env::var("GSETTINGS_BACKEND").as_deref(), Ok("keyfile"));
    let settings = |args: &[&str]| {
        let output = Command::new("/usr/bin/gsettings")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    settings(&["set", SCHEMA, "mode", "'manual'"]);
    settings(&[
        "set",
        SCHEMA,
        "autoconfig-url",
        r#""https://old.invalid/O'Reilly.pac""#,
    ]);
    settings(&["set", HTTP, "host", "'manual.invalid'"]);
    settings(&["set", HTTP, "port", "8080"]);

    let manager = xget_proxy::sysproxy::SysProxyManager::default();
    assert!(manager.read_system_state().manual_enabled);
    assert_eq!(
        manager.read_system_state().manual_server.as_deref(),
        Some("manual.invalid:8080")
    );
    manager.enable_pac(OURS).unwrap();
    assert_eq!(manager.read_system_state().pac_url.as_deref(), Some(OURS));

    settings(&[
        "set",
        SCHEMA,
        "autoconfig-url",
        "'https://external.invalid/pac'",
    ]);
    assert!(
        manager
            .disable_pac()
            .unwrap_err()
            .to_string()
            .contains("changed externally")
    );
    assert_eq!(
        manager.read_system_state().pac_url.as_deref(),
        Some("https://external.invalid/pac")
    );
    settings(&[
        "set",
        SCHEMA,
        "autoconfig-url",
        "'http://127.0.0.1:17890/proxy.pac'",
    ]);
    manager.disable_pac().unwrap();
    assert_eq!(settings(&["get", SCHEMA, "mode"]), "'manual'");
    let url = settings(&["get", SCHEMA, "autoconfig-url"]);
    assert_eq!(url, r#""https://old.invalid/O'Reilly.pac""#);
    assert_eq!(settings(&["get", HTTP, "host"]), "'manual.invalid'");
    assert_eq!(settings(&["get", HTTP, "port"]), "8080");
}

#[test]
fn posix_shell_quote_preserves_shell_metacharacters() {
    assert_eq!(
        shell_quote("/tmp/O'Reilly $HOME\nnext"),
        "'/tmp/O'\\''Reilly $HOME\nnext'"
    );
}

#[test]
fn clipboard_prefers_wayland_then_xclip_then_xsel() {
    assert_eq!(
        clipboard_program(true, true, true, true),
        Some("/usr/bin/wl-copy")
    );
    assert_eq!(
        clipboard_program(false, true, true, true),
        Some("/usr/bin/xclip")
    );
    assert_eq!(
        clipboard_program(false, false, false, true),
        Some("/usr/bin/xsel")
    );
    assert_eq!(clipboard_program(true, false, false, false), None);
}

#[test]
fn gnome_session_requires_gnome_desktop_and_display_bus() {
    assert!(gnome_session_available(&[
        ("XDG_CURRENT_DESKTOP", "ubuntu:GNOME"),
        ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
    ]));
    assert!(!gnome_session_available(&[
        ("XDG_CURRENT_DESKTOP", "KDE"),
        ("DBUS_SESSION_BUS_ADDRESS", "bus")
    ]));
    assert!(!gnome_session_available(&[(
        "XDG_CURRENT_DESKTOP",
        "GNOME"
    )]));
}
