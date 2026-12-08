use super::{PacSetting, PacSnapshot, PacStore, SysProxyState};
use anyhow::{bail, ensure, Context, Result};
use std::process::Command;

pub(super) struct GnomePacStore;

const SCHEMA: &str = "org.gnome.system.proxy";
const KEY: &str = "GNOME";
const URL: &str = "autoconfig-url";

fn session_scope() -> Result<String> {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default();
    ensure!(
        crate::linux::gnome_session_available(&[
            ("XDG_CURRENT_DESKTOP", &desktop),
            ("DBUS_SESSION_BUS_ADDRESS", &bus),
        ]),
        "System PAC requires a GNOME session with a user D-Bus connection"
    );
    Ok(format!(
        "{bus}\n{:?}\n{:?}",
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("DCONF_PROFILE")
    ))
}

fn gsettings(args: &[&str]) -> Result<String> {
    // A non-responding D-Bus settings service must not block cleanup indefinitely.
    let output = Command::new("/usr/bin/timeout")
        .args(["--kill-after=1s", "5s", "/usr/bin/gsettings"])
        .args(args)
        .output()
        .context("Could not run gsettings; install libglib2.0-bin and gsettings-desktop-schemas")?;
    ensure!(
        output.status.code() != Some(124),
        "gsettings timed out; check the GNOME session's D-Bus settings service"
    );
    ensure!(
        output.status.success(),
        "gsettings failed (check gsettings-desktop-schemas and your GNOME session): {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn string_value(raw: &str) -> Result<String> {
    let mut chars = raw.chars();
    let quote = chars.next().context("Empty gsettings response")?;
    ensure!(
        matches!(quote, '\'' | '"'),
        "Expected a quoted gsettings value"
    );
    let mut value = String::new();
    while let Some(ch) = chars.next() {
        if ch == quote {
            ensure!(chars.next().is_none(), "Trailing data in gsettings value");
            return Ok(value);
        }
        if ch != '\\' {
            value.push(ch);
            continue;
        }
        value.push(match chars.next() {
            Some('\\') => '\\',
            Some('\'') => '\'',
            Some('"') => '"',
            Some('a') => '\x07',
            Some('b') => '\x08',
            Some('f') => '\x0c',
            Some('n') => '\n',
            Some('r') => '\r',
            Some('t') => '\t',
            Some('v') => '\x0b',
            _ => bail!("Unsupported escape in gsettings value"),
        });
    }
    bail!("Unterminated gsettings value")
}

fn string_literal(value: &str) -> Result<String> {
    let mut output = String::from("'");
    for ch in value.chars() {
        match ch {
            '\'' => output.push_str("\\'"),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            '\x07' => output.push_str("\\a"),
            '\x08' => output.push_str("\\b"),
            '\x0b' => output.push_str("\\v"),
            '\x0c' => output.push_str("\\f"),
            '\0' => bail!("System PAC URL contains a NUL"),
            _ => output.push(ch),
        }
    }
    output.push('\'');
    Ok(output)
}

fn parse_setting(mode: &str, url: &str) -> Result<PacSetting> {
    let (enabled, manual) = match string_value(mode)?.as_str() {
        "auto" => (true, false),
        "manual" => (false, true),
        "none" => (false, false),
        _ => bail!("Unknown GNOME proxy mode"),
    };
    let url = string_value(url)?;
    Ok(PacSetting {
        url: (!url.is_empty()).then_some(url),
        enabled,
        manual,
    })
}

fn read_setting() -> Result<PacSetting> {
    parse_setting(
        &gsettings(&["get", SCHEMA, "mode"])?,
        &gsettings(&["get", SCHEMA, URL])?,
    )
}

fn mode(setting: &PacSetting) -> &'static str {
    match (setting.enabled, setting.manual) {
        (true, _) => "'auto'",
        (false, true) => "'manual'",
        (false, false) => "'none'",
    }
}

fn intermediate(from: &PacSetting, to: &PacSetting) -> Option<PacSetting> {
    if mode(from) == mode(to) || from.url == to.url {
        return None;
    }
    Some(if to.enabled {
        PacSetting {
            url: to.url.clone(),
            ..from.clone()
        }
    } else {
        PacSetting {
            url: from.url.clone(),
            ..to.clone()
        }
    })
}

impl PacStore for GnomePacStore {
    fn summary(&self) -> Result<SysProxyState> {
        session_scope()?;
        let setting = read_setting()?;
        let mut manual_server = None;
        if setting.manual {
            for schema in [
                "org.gnome.system.proxy.https",
                "org.gnome.system.proxy.http",
                "org.gnome.system.proxy.socks",
                "org.gnome.system.proxy.ftp",
            ] {
                let host = string_value(&gsettings(&["get", schema, "host"])?)?;
                if !host.is_empty() {
                    let port = gsettings(&["get", schema, "port"])?.parse::<u16>()?;
                    manual_server = Some(if host.contains(':') {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    });
                    break;
                }
            }
        }
        Ok(SysProxyState {
            pac_url: setting.url.filter(|_| setting.enabled),
            manual_enabled: setting.manual,
            manual_server,
        })
    }

    fn snapshot(&self) -> Result<PacSnapshot> {
        let scope = session_scope()?;
        let value = read_setting()?;
        Ok(PacSnapshot {
            scope,
            settings: [(KEY.to_owned(), value)].into(),
            eligible: [KEY.to_owned()].into(),
        })
    }

    fn keep_external_change_pending(&self) -> bool {
        true
    }

    fn intermediate(&self, from: &PacSetting, to: &PacSetting) -> Option<PacSetting> {
        intermediate(from, to)
    }

    fn write(&self, scope: &str, key: &str, from: &PacSetting, to: &PacSetting) -> Result<()> {
        ensure!(
            key == KEY && session_scope()? == scope,
            "GNOME session changed"
        );
        write_settings(from, to, read_setting, |field, value| {
            gsettings(&["set", SCHEMA, field, value]).map(|_| ())
        })
    }
}

fn write_settings(
    from: &PacSetting,
    to: &PacSetting,
    mut read: impl FnMut() -> Result<PacSetting>,
    mut set: impl FnMut(&str, &str) -> Result<()>,
) -> Result<()> {
    let mut expected = from.clone();
    let new_url = string_literal(to.url.as_deref().unwrap_or(""))?;
    // Set the URL before activating auto mode, but leave auto mode before restoring a dormant URL.
    for field in if to.enabled {
        [URL, "mode"]
    } else {
        ["mode", URL]
    } {
        if field == URL {
            if expected.url == to.url {
                continue;
            }
            ensure!(
                read()? == expected,
                "GNOME PAC changed externally before writing URL"
            );
            set(URL, &new_url)?;
            expected.url.clone_from(&to.url);
        } else {
            if mode(&expected) == mode(to) {
                continue;
            }
            ensure!(
                read()? == expected,
                "GNOME PAC changed externally before writing mode"
            );
            set("mode", mode(to))?;
            expected.enabled = to.enabled;
            expected.manual = to.manual;
        }
        ensure!(
            read()? == expected,
            "GNOME PAC write could not be verified; settings may be locked or externally changed"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_quoted_urls_and_rejects_invalid_mode_or_trailing_data() {
        let setting =
            parse_setting("'manual'", r#""https://example.invalid/O'Reilly.pac""#).unwrap();
        assert!(setting.manual && !setting.enabled);
        assert_eq!(
            setting.url.as_deref(),
            Some("https://example.invalid/O'Reilly.pac")
        );
        assert!(parse_setting("'unknown'", "''").is_err());
        assert!(parse_setting("'auto'", "'url' other").is_err());
        assert!(parse_setting("'auto'", "'unfinished").is_err());
    }

    #[test]
    fn partial_enable_and_restore_preserve_the_original_manual_mode() {
        let old = parse_setting("'manual'", "'https://old.invalid/pac'").unwrap();
        let new = parse_setting("'auto'", "'http://127.0.0.1/proxy.pac'").unwrap();
        let partial_enable = intermediate(&old, &new).unwrap();
        assert_eq!(mode(&partial_enable), "'manual'");
        assert_eq!(partial_enable.url, new.url);
        assert_eq!(intermediate(&new, &old), Some(partial_enable));
        assert_ne!(
            old,
            parse_setting("'none'", "'https://old.invalid/pac'").unwrap()
        );
    }

    #[test]
    fn external_change_between_fields_prevents_second_write() {
        use std::cell::{Cell, RefCell};
        let from = parse_setting("'manual'", "'https://before.invalid'").unwrap();
        let to = parse_setting("'auto'", "'http://127.0.0.1/proxy.pac'").unwrap();
        let external = parse_setting("'none'", "'https://changed.invalid'").unwrap();
        let state = RefCell::new(from.clone());
        let reads = Cell::new(0);
        let changes = RefCell::new(Vec::new());
        let result = write_settings(
            &from,
            &to,
            || {
                reads.set(reads.get() + 1);
                if reads.get() == 3 {
                    *state.borrow_mut() = external.clone();
                }
                Ok(state.borrow().clone())
            },
            |field, value| {
                changes.borrow_mut().push(field.to_string());
                let mut state = state.borrow_mut();
                if field == URL {
                    state.url = Some(string_value(value)?);
                } else {
                    state.enabled = true;
                    state.manual = false;
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(*changes.borrow(), [URL]);
        assert_eq!(*state.borrow(), external);
    }

    #[test]
    fn string_literal_escapes_quotes_and_backslashes() {
        assert_eq!(string_literal("a'b\\c").unwrap(), r"'a\'b\\c'");
        assert_eq!(string_value(r"'a\'b\\c'").unwrap(), "a'b\\c");
    }
}
