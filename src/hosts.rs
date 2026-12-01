use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tracing::{info, warn};

const BEGIN_MARKER: &str = "# >>> xget-proxy (managed, do not edit) >>>";
const END_MARKER: &str = "# <<< xget-proxy <<<";

pub fn default_hosts_path() -> PathBuf {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root)
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

/// Remove any existing managed xget-proxy block from `content`.
pub fn strip_managed_block(content: &str) -> String {
    let mut out = Vec::new();
    let mut inside = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == BEGIN_MARKER {
            inside = true;
            continue;
        }
        if trimmed == END_MARKER {
            inside = false;
            continue;
        }
        if !inside {
            out.push(line);
        }
    }
    while out.last().map(|l| l.trim().is_empty()).unwrap_or(false) && out.len() > 1 {
        out.pop();
    }
    let sep = if cfg!(windows) { "\r\n" } else { "\n" };
    let mut joined = out.join(sep);
    if !joined.is_empty() && !joined.ends_with(sep) {
        joined.push_str(sep);
    }
    joined
}

/// Build updated hosts file content with managed block appended cleanly.
pub fn apply_managed_block(existing: &str, bind_ip: &str, hosts: &[String]) -> String {
    let mut base = strip_managed_block(existing);
    if hosts.is_empty() {
        return base;
    }
    let sep = if cfg!(windows) { "\r\n" } else { "\n" };
    if !base.is_empty() && !base.ends_with(&format!("{sep}{sep}")) {
        base.push_str(sep);
    }
    base.push_str(BEGIN_MARKER);
    base.push_str(sep);
    for h in hosts {
        base.push_str(&format!("{bind_ip} {h}{sep}"));
    }
    base.push_str(END_MARKER);
    base.push_str(sep);
    base
}

/// Read managed hosts entries currently present in `path`.
pub fn read_managed_entries(path: &Path) -> Result<Vec<String>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read hosts file {}", path.display()))?;
    let mut entries = Vec::new();
    let mut inside = false;
    for line in content.lines() {
        let t = line.trim();
        if t == BEGIN_MARKER {
            inside = true;
            continue;
        }
        if t == END_MARKER {
            inside = false;
            continue;
        }
        if inside && !t.is_empty() && !t.starts_with('#') {
            entries.push(t.to_string());
        }
    }
    Ok(entries)
}

pub fn clean_hosts_file(path: &Path) -> Result<bool> {
    let existing = fs::read_to_string(path)
        .with_context(|| format!("failed to read hosts file {}", path.display()))?;
    if !existing.contains(BEGIN_MARKER) {
        return Ok(false);
    }
    let cleaned = strip_managed_block(&existing);
    fs::write(path, cleaned).with_context(|| {
        format!(
            "failed to write hosts file {} (Administrator privileges required)",
            path.display()
        )
    })?;
    flush_dns_cache();
    Ok(true)
}

pub fn flush_dns_cache() {
    if cfg!(windows) {
        match Command::new("ipconfig").arg("/flushdns").output() {
            Ok(out) if out.status.success() => info!("flushed Windows DNS resolver cache"),
            Ok(out) => warn!(
                code = ?out.status.code(),
                "ipconfig /flushdns exited with non-zero status"
            ),
            Err(e) => warn!(error = %e, "failed to invoke ipconfig /flushdns"),
        }
    }
}

/// RAII guard that writes managed hosts entries on creation and restores the hosts file on Drop.
pub struct HostsGuard {
    path: PathBuf,
    active: bool,
}

impl HostsGuard {
    pub fn install(path: PathBuf, bind_ip: &str, hosts: &[String]) -> Result<Self> {
        let existing = fs::read_to_string(&path)
            .with_context(|| format!("failed to read hosts file {}", path.display()))?;
        let updated = apply_managed_block(&existing, bind_ip, hosts);
        fs::write(&path, updated).with_context(|| {
            format!(
                "failed to write hosts file {} — please run xget-proxy as Administrator when using --hosts",
                path.display()
            )
        })?;
        flush_dns_cache();
        info!(
            path = %path.display(),
            bind_ip = %bind_ip,
            count = hosts.len(),
            "installed managed hosts entries"
        );
        Ok(Self { path, active: true })
    }

    pub fn restore_now(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        let changed = clean_hosts_file(&self.path)?;
        self.active = false;
        if changed {
            info!(path = %self.path.display(), "restored hosts file");
        }
        Ok(())
    }
}

impl Drop for HostsGuard {
    fn drop(&mut self) {
        if let Err(e) = self.restore_now() {
            warn!(path = %self.path.display(), error = %e, "failed to restore hosts file");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_apply_is_idempotent_and_strips_cleanly() {
        let orig = "127.0.0.1 localhost\n# user comment\n10.0.0.1 dev.local\n";
        let hosts = vec![
            "github.com".to_string(),
            "raw.githubusercontent.com".to_string(),
        ];
        let applied1 = apply_managed_block(orig, "127.0.0.2", &hosts);
        assert!(applied1.contains("127.0.0.2 github.com"));
        assert!(applied1.contains("10.0.0.1 dev.local"));

        let applied2 = apply_managed_block(&applied1, "127.0.0.2", &hosts);
        assert_eq!(applied1, applied2);

        let cleaned = strip_managed_block(&applied2);
        assert!(!cleaned.contains("127.0.0.2 github.com"));
        assert!(cleaned.contains("10.0.0.1 dev.local"));
        assert!(cleaned.contains("127.0.0.1 localhost"));
    }
}
