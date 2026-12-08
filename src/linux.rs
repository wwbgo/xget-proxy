use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
pub(crate) mod listener;

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn authorized_listener_helper() -> Option<Result<()>> {
    listener::helper()
}

pub fn shell_quote(value: &str) -> String {
    crate::shell_quote(value)
}

fn clipboard_candidates(
    wayland: bool,
    wl_copy: bool,
    xclip: bool,
    xsel: bool,
) -> impl Iterator<Item = &'static str> {
    [
        (wayland && wl_copy, "/usr/bin/wl-copy"),
        (xclip, "/usr/bin/xclip"),
        (xsel, "/usr/bin/xsel"),
    ]
    .into_iter()
    .filter_map(|(enabled, path)| enabled.then_some(path))
}

pub fn clipboard_program(
    wayland: bool,
    wl_copy: bool,
    xclip: bool,
    xsel: bool,
) -> Option<&'static str> {
    clipboard_candidates(wayland, wl_copy, xclip, xsel).next()
}

pub fn gnome_session_available(vars: &[(&str, &str)]) -> bool {
    let get = |name| {
        vars.iter()
            .find_map(|(key, value)| (*key == name).then_some(*value))
    };
    get("XDG_CURRENT_DESKTOP").is_some_and(|value| {
        value
            .split(':')
            .any(|name| name.eq_ignore_ascii_case("GNOME"))
    }) && get("DBUS_SESSION_BUS_ADDRESS").is_some_and(|value| !value.trim().is_empty())
}

fn write_clipboard(program: &str, text: &str) -> Result<()> {
    let mut command = Command::new(program);
    match program {
        "/usr/bin/xclip" => {
            command.args(["-selection", "clipboard"]);
        }
        "/usr/bin/xsel" => {
            command.args(["--clipboard", "--input"]);
        }
        _ => {}
    }
    let mut child = command
        .stdin(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to start {program}"))?;
    let write = child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(text.as_bytes());
    let status = child.wait()?;
    anyhow::ensure!(status.success(), "{program} exited with {status}");
    write.with_context(|| format!("failed to send clipboard data to {program}"))
}

pub fn copy_to_clipboard(text: &str) -> Result<()> {
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|value| !value.is_empty());
    let has = |program: &str| Path::new(program).is_file();
    let mut failures = Vec::new();
    for program in clipboard_candidates(
        wayland,
        has("/usr/bin/wl-copy"),
        has("/usr/bin/xclip"),
        has("/usr/bin/xsel"),
    ) {
        match write_clipboard(program, text) {
            Ok(()) => return Ok(()),
            Err(error) => failures.push(format!("{error:#}")),
        }
    }
    anyhow::bail!("Could not copy to the desktop clipboard; check your session and install wl-clipboard, xclip, or xsel. {}", failures.join("; "));
}

fn open_command(path: &Path) -> Result<Command> {
    let mut command = Command::new("/usr/bin/xdg-open");
    command.arg(std::path::absolute(path)?);
    Ok(command)
}

pub fn open_in_shell(path: &Path) -> Result<()> {
    let mut child = open_command(path)?
        .spawn()
        .with_context(|| format!("failed to open {} with xdg-open", path.display()))?;
    std::thread::spawn(move || match child.wait() {
        Ok(status) if status.success() => {}
        Ok(status) => tracing::warn!(%status, "xdg-open failed"),
        Err(error) => tracing::warn!(%error, "could not wait for xdg-open"),
    });
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn tray_host_available() -> Result<()> {
    let output = Command::new("/usr/bin/gdbus")
        .args([
            "call",
            "--session",
            "--timeout",
            "2",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.NameHasOwner",
            "org.kde.StatusNotifierWatcher",
        ])
        .output()
        .context("could not query the session bus with gdbus")?;
    anyhow::ensure!(
        output.status.success(),
        "could not query the tray host: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    if String::from_utf8_lossy(&output.stdout).trim() == "(true,)" {
        Ok(())
    } else {
        anyhow::bail!("no StatusNotifierWatcher on the session bus")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_handles_shell_data() {
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn desktop_name_must_contain_a_gnome_token_not_a_substring() {
        let session = |desktop| {
            gnome_session_available(&[
                ("XDG_CURRENT_DESKTOP", desktop),
                ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/session-bus"),
            ])
        };
        assert!(session("ubuntu:GNOME"));
        assert!(!session("NOTGNOME"));
        assert!(!gnome_session_available(&[(
            "XDG_CURRENT_DESKTOP",
            "GNOME"
        )]));
    }

    #[test]
    fn clipboard_fallback_order_includes_all_available_helpers() {
        assert_eq!(
            clipboard_candidates(true, true, true, true).collect::<Vec<_>>(),
            ["/usr/bin/wl-copy", "/usr/bin/xclip", "/usr/bin/xsel"]
        );
        assert_eq!(
            clipboard_candidates(false, true, false, true).collect::<Vec<_>>(),
            ["/usr/bin/xsel"]
        );
    }

    #[test]
    fn xdg_open_receives_a_single_absolute_path_even_with_shell_metacharacters() {
        let path = Path::new("-file with 'quotes' & $variables.toml");
        let command = open_command(path).unwrap();
        assert_eq!(command.get_program(), "/usr/bin/xdg-open");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [std::env::current_dir().unwrap().join(path).as_os_str()]
        );
    }
}
