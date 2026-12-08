use super::{strip_managed_block, BEGIN_MARKER, END_MARKER};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Seek, Write};
use std::net::IpAddr;
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

const HOSTS: &str = "/etc/hosts";
const FLAG: &str = "--linux-managed-hosts";
const LIMIT: u64 = 8 * 1024 * 1024;
const RESOLVERS: [(&str, &str); 2] = [
    ("/usr/bin/resolvectl", "flush-caches"),
    ("/usr/bin/systemd-resolve", "--flush-caches"),
];

#[derive(Serialize)]
struct Change<'a> {
    expected: &'a str,
    updated: &'a str,
}

#[derive(Deserialize)]
struct Incoming {
    expected: String,
    updated: String,
}

fn inspect_block(text: &str, validate_entries: bool) -> Result<bool> {
    let mut opened = false;
    let mut seen = false;
    let mut owner = false;
    for line in text.lines() {
        let line = line.trim();
        if line == BEGIN_MARKER {
            ensure!(!seen, "Ambiguous hosts markers");
            seen = true;
            opened = true;
        } else if line == END_MARKER {
            ensure!(
                opened && (!validate_entries || owner),
                "Malformed managed hosts block"
            );
            opened = false;
        } else if opened && validate_entries {
            if !owner {
                let token = line
                    .strip_prefix("# xget-proxy owner: ")
                    .context("Missing managed hosts owner")?;
                ensure!(
                    token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit()),
                    "Invalid hosts owner"
                );
                owner = true;
            } else {
                let mut fields = line.split_ascii_whitespace();
                let ip = fields
                    .next()
                    .context("Missing hosts address")?
                    .parse::<IpAddr>()?;
                let host = fields.next().context("Missing hosts domain")?;
                ensure!(
                    ip.is_loopback()
                        && fields.next().is_none()
                        && host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                    "Only one loopback mapping is allowed per managed line"
                );
            }
        }
    }
    ensure!(!opened, "Unterminated managed hosts block");
    Ok(seen)
}

fn exchange(left: &Path, right: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let left = std::ffi::CString::new(left.as_os_str().as_bytes())?;
    let right = std::ffi::CString::new(right.as_os_str().as_bytes())?;
    // SAFETY: both path buffers are NUL-terminated and live through the call.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            left.as_ptr(),
            libc::AT_FDCWD,
            right.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

fn matches_file(path: &Path, identity: &fs::Metadata, expected: &str) -> Result<bool> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.dev() != identity.dev() || meta.ino() != identity.ino() {
        return Ok(false);
    }
    let mut text = String::new();
    (&mut file).take(LIMIT + 1).read_to_string(&mut text)?;
    let named = fs::symlink_metadata(path)?;
    Ok(text == expected && named.dev() == meta.dev() && named.ino() == meta.ino())
}

fn replace(path: &Path, change: &Change<'_>) -> Result<()> {
    replace_with_exchange(path, change, exchange)
}

fn replace_with_exchange(
    path: &Path,
    change: &Change<'_>,
    swap: impl FnOnce(&Path, &Path) -> Result<()>,
) -> Result<()> {
    let had_block = inspect_block(change.expected, false)?;
    let has_block = inspect_block(change.updated, true)?;
    ensure!(
        had_block != has_block
            && strip_managed_block(change.expected) == strip_managed_block(change.updated),
        "Authorized hosts update may only add or remove the xget-proxy block"
    );
    let original = fs::symlink_metadata(path)?;
    ensure!(
        original.is_file() && !original.file_type().is_symlink(),
        "System hosts must be a regular file"
    );
    let mut source = File::open(path)?;
    source
        .try_lock()
        .context("System hosts is already being updated")?;
    let original = source.metadata()?;
    let same_inode = |meta: &fs::Metadata| {
        meta.is_file() && meta.dev() == original.dev() && meta.ino() == original.ino()
    };
    let check = |source: &mut File| -> Result<()> {
        source.rewind()?;
        let mut text = String::new();
        source.take(LIMIT + 1).read_to_string(&mut text)?;
        ensure!(
            same_inode(&fs::symlink_metadata(path)?) && text == change.expected,
            "System hosts changed while awaiting authorization; retry without overwriting it"
        );
        Ok(())
    };
    check(&mut source)?;
    let temp = path.with_file_name(format!(".xget-hosts-{:032x}.tmp", rand::random::<u128>()));
    let mut dest = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    let mut keep_displaced = false;
    let result = (|| -> Result<()> {
        dest.write_all(change.updated.as_bytes())?;
        fchown(&dest, Some(original.uid()), Some(original.gid()))?;
        dest.set_permissions(Permissions::from_mode(original.mode() & 0o7777))?;
        dest.sync_all()?;
        check(&mut source)?;
        let staged = dest.metadata()?;
        swap(&temp, path).context("Could not atomically exchange system hosts")?;
        // The displaced file could contain edits made just before the exchange.
        // Never unlink it unless it matches the authorized snapshot.
        keep_displaced = true;
        if !matches_file(&temp, &original, change.expected).unwrap_or(false) {
            ensure!(
                matches_file(path, &staged, change.updated).unwrap_or(false),
                "System hosts changed again; the displaced file was preserved at {}",
                temp.display()
            );
            exchange(&temp, path).with_context(|| {
                format!(
                    "Could not restore conflicting system hosts; original preserved at {}",
                    temp.display()
                )
            })?;
            keep_displaced = false;
            bail!("System hosts changed during replacement; concurrent contents were restored");
        }
        keep_displaced = false;
        Ok(())
    })();
    if !keep_displaced {
        if let Err(error) = fs::remove_file(&temp) {
            tracing::warn!(path = %temp.display(), %error, "Could not remove temporary hosts file");
        }
    }
    result
}

fn flush_dns() -> Result<()> {
    let mut errors = Vec::new();
    for (program, arg) in RESOLVERS {
        if !Path::new(program).is_file() {
            continue;
        }
        match Command::new("/usr/bin/timeout")
            .args(["--kill-after=1s", "5s", program, arg])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .output()
        {
            Ok(output) if output.status.success() => return Ok(()),
            Ok(output) => errors.push(format!(
                "{program}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(err) => errors.push(format!("{program}: {err}")),
        }
    }
    ensure!(
        !errors.is_empty(),
        "Neither resolvectl nor systemd-resolve is installed"
    );
    bail!("{}", errors.join("; "))
}

pub(super) fn helper() -> Option<Result<()>> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != FLAG {
        return None;
    }
    Some((|| {
        let uid = Command::new("/usr/bin/id").arg("-u").output()?;
        ensure!(
            args.next().is_none() && uid.status.success() && uid.stdout == b"0\n",
            "Fixed hosts helper requires administrator authorization and no arguments"
        );
        let mut request = Vec::new();
        std::io::stdin()
            .lock()
            .take(LIMIT + 1)
            .read_to_end(&mut request)?;
        ensure!(request.len() as u64 <= LIMIT, "Hosts request too large");
        let change: Incoming = serde_json::from_slice(&request)?;
        replace(
            Path::new(HOSTS),
            &Change {
                expected: &change.expected,
                updated: &change.updated,
            },
        )?;
        if let Err(error) = flush_dns() {
            eprintln!("Hosts updated, but DNS cache refresh failed: {error:#}");
        }
        Ok(())
    })())
}

pub(super) fn replace_system_hosts(expected: &str, updated: &str) -> Result<()> {
    let data = serde_json::to_vec(&Change { expected, updated })?;
    ensure!(data.len() as u64 <= LIMIT, "Hosts request too large");
    ensure!(
        Path::new("/usr/bin/pkexec").is_file(),
        "Missing pkexec; install the pkexec package"
    );
    ensure!(
        Path::new("/usr/bin/xget-proxy").is_file(),
        "Install the Ubuntu .deb to enable the authorized hosts helper"
    );
    let mut child = Command::new("/usr/bin/pkexec")
        .args(["/usr/bin/xget-proxy", FLAG])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child.stdin.take().expect("piped stdin").write_all(&data);
    let output = child.wait_with_output()?;
    let detail = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success(),
        "Hosts authorization or update failed ({}): {}",
        output.status,
        detail.trim()
    );
    write?;
    if !detail.trim().is_empty() {
        tracing::warn!(detail = detail.trim(), "Hosts changed with a DNS warning");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn correct_block() -> String {
        format!("127.0.0.1 localhost\n\n{BEGIN_MARKER}\n# xget-proxy owner: 0123456789abcdef0123456789abcdef\n127.0.0.1 github.com\n{END_MARKER}\n")
    }

    #[test]
    fn replacement_rejects_unrelated_changes_and_concurrent_edit_without_writes() {
        let path = std::env::temp_dir().join(format!("xget-hosts-{:032x}", rand::random::<u128>()));
        let baseline = "127.0.0.1 localhost\n";
        let actual = "127.0.0.1 localhost\n127.0.0.1 user-edited.invalid\n";
        fs::write(&path, actual).unwrap();
        let block = correct_block();
        let concurrent = replace(
            &path,
            &Change {
                expected: baseline,
                updated: &block,
            },
        )
        .unwrap_err();
        assert!(concurrent.to_string().contains("changed while awaiting"));
        let unauthorized = block.replace("localhost", "unrelated-change");
        assert!(replace(
            &path,
            &Change {
                expected: baseline,
                updated: &unauthorized
            }
        )
        .is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), actual);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn edit_in_final_exchange_window_is_restored() {
        let path = std::env::temp_dir().join(format!("xget-hosts-{:032x}", rand::random::<u128>()));
        let baseline = "127.0.0.1 localhost\n";
        let edited = "127.0.0.1 localhost\n192.0.2.1 user-edit.invalid\n";
        fs::write(&path, baseline).unwrap();
        let block = correct_block();
        let failure = replace_with_exchange(
            &path,
            &Change {
                expected: baseline,
                updated: &block,
            },
            |staged, path| {
                fs::write(path, edited)?;
                exchange(staged, path)
            },
        )
        .unwrap_err();
        assert!(failure
            .to_string()
            .contains("concurrent contents were restored"));
        assert_eq!(fs::read_to_string(&path).unwrap(), edited);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn replacement_preserves_file_metadata_and_limits_the_managed_block_to_loopback() {
        let path = std::env::temp_dir().join(format!("xget-hosts-{:032x}", rand::random::<u128>()));
        let baseline = "127.0.0.1 localhost\n";
        fs::write(&path, baseline).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
        let expected = fs::metadata(&path).unwrap();
        let block = correct_block();
        let external = block.replace("127.0.0.1 github", "192.0.2.1 github");
        assert!(replace(
            &path,
            &Change {
                expected: baseline,
                updated: &external
            }
        )
        .is_err());
        replace(
            &path,
            &Change {
                expected: baseline,
                updated: &block,
            },
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), block);
        let result = fs::metadata(&path).unwrap();
        assert_eq!(
            (result.uid(), result.gid(), result.mode()),
            (expected.uid(), expected.gid(), expected.mode())
        );
        fs::remove_file(path).unwrap();
    }
}
