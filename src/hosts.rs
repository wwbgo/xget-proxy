use anyhow::{Context, Result};
use std::fs;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use tracing::{info, warn};

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn linux_hosts_helper() -> Option<Result<()>> {
    linux::helper()
}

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
    if !existing.lines().any(|line| line.trim() == BEGIN_MARKER) {
        return Ok(false);
    }
    let cleaned = strip_managed_block(&existing);
    write_hosts(path, &existing, &cleaned)?;
    Ok(true)
}

fn write_hosts(path: &Path, expected: &str, updated: &str) -> Result<()> {
    if expected == updated { return Ok(()); }
    #[cfg(target_os = "linux")]
    if path == Path::new("/etc/hosts") {
        return linux::replace_system_hosts(expected, updated);
    }
    #[cfg(target_os = "macos")]
    if path == Path::new("/etc/hosts") || path == Path::new("/private/etc/hosts") {
        // Darwin replaces the inode atomically. Hold an advisory lock on the
        // current inode through the privileged compare-and-replace.
        let file = fs::File::open(path)?;
        file.try_lock().context("system hosts is already being updated; retry the operation")?;
        let result = darwin::replace_system_hosts(expected, updated);
        drop(file);
        return result;
    }
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)
        .with_context(|| format!("failed to open hosts file for writing: {}", path.display()))?;
    file.try_lock().context("hosts file is already being updated; retry the operation")?;
    let mut current = String::new();
    file.read_to_string(&mut current)?;
    anyhow::ensure!(current == expected, "hosts file changed; retry the operation");
    file.rewind()?;
    file.write_all(updated.as_bytes())?;
    file.set_len(updated.len().try_into()?)?;
    // Release the Linux flock explicitly; another thread may have forked
    // while this descriptor was open, before the child's close-on-exec.
    #[cfg(target_os = "linux")]
    if let Err(error) = file.unlock() {
        warn!(%error, "could not explicitly release hosts lock");
    }
    drop(file);
    flush_dns_cache();
    Ok(())
}

pub fn flush_dns_cache() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = Command::new("ipconfig");
        cmd.arg("/flushdns").creation_flags(CREATE_NO_WINDOW);
        match cmd.output() {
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
    owner: Option<String>,
}

impl HostsGuard {
    pub fn install(path: PathBuf, bind_ip: &str, hosts: &[String]) -> Result<Self> {
        let ip: std::net::IpAddr = bind_ip.parse().context("invalid hosts loopback IP")?;
        anyhow::ensure!(ip.is_loopback(), "hosts mappings require a loopback IP");
        anyhow::ensure!(hosts.iter().all(|host| !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))), "invalid domain in managed hosts entries");
        let existing = fs::read_to_string(&path)
            .with_context(|| format!("failed to read hosts file {}", path.display()))?;
        if hosts.is_empty() { return Ok(Self { path, owner: None }); }
        anyhow::ensure!(!existing.lines().any(|line| line.trim() == BEGIN_MARKER),
            "hosts already contains a managed block; stop the other instance or run hosts clean if it is stale");
        let owner = format!("# xget-proxy owner: {:032x}", rand::random::<u128>());
        let sep = if cfg!(windows) { "\r\n" } else { "\n" };
        let updated = apply_managed_block(&existing, bind_ip, hosts).replacen(
            &format!("{BEGIN_MARKER}{sep}"), &format!("{BEGIN_MARKER}{sep}{owner}{sep}"), 1);
        write_hosts(&path, &existing, &updated)
            .with_context(|| format!("Could not update hosts file {} (system file needs administrator authorization)", path.display()))?;
        info!(
            path = %path.display(),
            bind_ip = %bind_ip,
            count = hosts.len(),
            "installed managed hosts entries"
        );
        Ok(Self { path, owner: Some(owner) })
    }

    pub fn restore_now(&mut self) -> Result<()> {
        let Some(owner) = &self.owner else { return Ok(()) };
        let existing = fs::read_to_string(&self.path)
            .with_context(|| format!("failed to read hosts file {}", self.path.display()))?;
        let mut lines = existing.lines();
        let is_owned = lines.by_ref().find(|line| line.trim() == BEGIN_MARKER).is_some()
            && lines.next() == Some(owner.as_str());
        if is_owned {
            write_hosts(&self.path, &existing, &strip_managed_block(&existing))?;
            info!(path = %self.path.display(), "restored hosts file");
        }
        self.owner = None;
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
    fn rejects_custom_hosts_that_could_insert_additional_mappings() {
        let path = std::env::temp_dir().join(format!("xget-hosts-{:032x}", rand::random::<u128>()));
        let baseline = "127.0.0.1 localhost\n";
        fs::write(&path, baseline).unwrap();
        let result = HostsGuard::install(path.clone(), "127.0.0.1", &["github.com\n127.0.0.1 extra.invalid".into()]);
        let content = fs::read_to_string(&path).unwrap();
        let ok = result.is_err();
        drop(result);
        fs::remove_file(path).unwrap();
        assert!(ok);
        assert_eq!(content, baseline);
    }

    #[test]
    fn a_second_guard_must_not_take_over_an_existing_hosts_block() {
        let path = std::env::temp_dir().join(format!("xget-hosts-{:032x}", rand::random::<u128>()));
        fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        let mut first = HostsGuard::install(path.clone(), "127.0.0.1", &["first.invalid".into()]).unwrap();
        let second = HostsGuard::install(path.clone(), "127.0.0.1", &["second.invalid".into()]);
        assert!(second.is_err());
        assert_eq!(read_managed_entries(&path).unwrap(), ["127.0.0.1 first.invalid"]);
        first.restore_now().unwrap();
        assert!(read_managed_entries(&path).unwrap().is_empty());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn an_old_guard_cannot_clean_a_new_instances_block() {
        let path = std::env::temp_dir().join(format!("xget-hosts-{:032x}", rand::random::<u128>()));
        fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        let mut first = HostsGuard::install(path.clone(), "127.0.0.1", &["same.invalid".into()]).unwrap();
        clean_hosts_file(&path).unwrap();
        let mut second = HostsGuard::install(path.clone(), "127.0.0.1", &["same.invalid".into()]).unwrap();
        first.restore_now().unwrap();
        assert_eq!(read_managed_entries(&path).unwrap(), ["127.0.0.1 same.invalid"]);
        second.restore_now().unwrap();
        fs::remove_file(path).unwrap();
    }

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
