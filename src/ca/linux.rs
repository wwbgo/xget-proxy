use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const TRUST: &str = "/usr/bin/trust";
const TOOL: &str = "/usr/bin/p11-kit";
const USER_FILTER: &str =
    "--filter=pkcs11:library-description=PKCS%2311%20Kit%20Trust%20Module;token=User%20Trust";
const MANAGED: &str = "/usr/local/share/ca-certificates/xget-proxy.crt";
const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
const UPDATE: &str = "/usr/sbin/update-ca-certificates";
const LIMIT: u64 = 64 * 1024;
const NO_USER_TRUST: &str = "No unambiguous writable p11-kit User Trust token. Use 'xget-proxy ca env' for client-specific trust, or explicitly run 'xget-proxy ca install --machine' from the installed Ubuntu package.";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    Install,
    Remove,
}

impl Operation {
    fn flag(self) -> &'static str {
        match self {
            Self::Install => "--linux-ca-install",
            Self::Remove => "--linux-ca-remove",
        }
    }
}

type Fingerprint = [u8; 32];

fn fingerprint(data: &[u8]) -> Result<Fingerprint> {
    let text = std::str::from_utf8(data)?.trim();
    let body = text
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|text| text.strip_suffix("-----END CERTIFICATE-----"))
        .context("Expected a single PEM CA certificate")?;
    ensure!(
        body.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\r' | b'\n')),
        "Unexpected data in PEM CA certificate"
    );
    let cert = rustls_pemfile::certs(&mut text.as_bytes())
        .next()
        .context("Missing CA certificate")??;
    let id = Sha256::digest(cert.as_ref()).into();
    rustls::RootCertStore::empty()
        .add(cert)
        .context("Invalid X.509 certificate")?;
    Ok(id)
}

fn cert_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("Could not read {}", path.display()))?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= LIMIT, "CA certificate is too large");
    Ok(bytes)
}

fn bundle_contains(path: &Path, id: Fingerprint) -> Result<bool> {
    let mut reader = BufReader::new(
        File::open(path).with_context(|| format!("Could not read CA bundle {}", path.display()))?,
    );
    for cert in rustls_pemfile::certs(&mut reader) {
        let digest: Fingerprint = Sha256::digest(cert?.as_ref()).into();
        if digest == id {
            return Ok(true);
        }
    }
    Ok(false)
}

fn timed_tool(program: &str, args: &[&OsStr], package: &str) -> Result<String> {
    ensure!(
        Path::new(program).is_file(),
        "Missing {program}; install {package}"
    );
    let output = Command::new("/usr/bin/timeout")
        .args(["--kill-after=1s", "15s", program])
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .with_context(|| format!("Could not run {program}"))?;
    ensure!(
        output.status.success(),
        "{program} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn command_args<'a>(args: &[&'a str]) -> Vec<&'a OsStr> {
    args.iter().copied().map(OsStr::new).collect()
}

fn effective_root() -> Result<bool> {
    Ok(timed_tool("/usr/bin/id", &[OsStr::new("-u")], "coreutils")?.trim() == "0")
}

// list-modules identifies the fixed user token; 'trust anchor --store' cannot
// select a token. Fail closed when another token might be writable.
fn user_token_inventory(output: &str) -> (bool, bool) {
    let mut module = "";
    let mut token = None;
    let mut writable = 0;
    let mut user_tokens = 0;
    let mut user_writable = false;
    let mut finish = |token: Option<(&str, &str, bool, bool)>| {
        if let Some((module, label, flags, read_only)) = token {
            let user = module == "p11-kit-trust" && label == "User Trust";
            user_tokens += usize::from(user);
            writable += usize::from(!flags || !read_only);
            user_writable |= user && flags && !read_only;
        }
    };
    for line in output.lines() {
        let field = line.trim();
        if let Some(name) = field.strip_prefix("module: ") {
            finish(token.take());
            module = name;
        } else if let Some(label) = field.strip_prefix("token: ") {
            finish(token.take());
            token = Some((module, label, false, false));
        } else if let Some((_, _, flags, read_only)) = token.as_mut() {
            *flags |= field == "flags:";
            *read_only |= field == "write-protected";
        }
    }
    finish(token);
    (
        user_tokens == 1,
        user_tokens == 1 && user_writable && writable == 1,
    )
}

fn user_inventory() -> Result<(bool, bool)> {
    ensure!(
        Path::new(TRUST).is_file(),
        "Missing {TRUST}; install p11-kit"
    );
    Ok(user_token_inventory(&timed_tool(
        TOOL,
        &command_args(&["list-modules"]),
        "p11-kit",
    )?))
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(parent: &Path) -> Result<Self> {
        let path = parent.join(format!(".xget-proxy-{:032x}", rand::random::<u128>()));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn user_has(id: Fingerprint, anchors_only: bool) -> Result<bool> {
    let scratch = Scratch::new(&std::env::temp_dir())?;
    let bundle = scratch.0.join("export.pem");
    timed_tool(
        TRUST,
        &[
            OsStr::new("extract"),
            OsStr::new(if anchors_only {
                "--filter=ca-anchors"
            } else {
                "--filter=certificates"
            }),
            OsStr::new(USER_FILTER),
            OsStr::new("--format=pem-bundle"),
            bundle.as_os_str(),
        ],
        "p11-kit",
    )?;
    if !bundle.try_exists()? {
        return Ok(false);
    }
    bundle_contains(&bundle, id)
}

fn user_change(operation: Operation, bytes: &[u8], id: Fingerprint) -> Result<Option<String>> {
    ensure!(
        !effective_root()?,
        "User CA trust must be managed as the desktop user, not root"
    );
    let (_, writable) = user_inventory()?;
    ensure!(writable, "{NO_USER_TRUST}");
    // Do not repurpose an existing exact certificate if it was distrusted.
    let installed = user_has(id, true)?;
    if operation == Operation::Install && installed {
        return Ok(Some(String::new()));
    }
    if operation == Operation::Remove && !installed {
        return Ok(None);
    }
    if operation == Operation::Install {
        ensure!(
            !user_has(id, false)?,
            "The exact certificate already has non-anchor user trust settings; no changes made"
        );
    }
    let scratch = Scratch::new(&std::env::temp_dir())?;
    let cert = scratch.0.join("ca.crt");
    fs::write(&cert, bytes)?;
    let change = |op| {
        timed_tool(
            TRUST,
            &[
                OsStr::new("anchor"),
                OsStr::new(if op == Operation::Install {
                    "--store"
                } else {
                    "--remove"
                }),
                cert.as_os_str(),
            ],
            "p11-kit",
        )
    };
    let result = change(operation).and_then(|out| {
        ensure!(
            user_has(id, true)? == (operation == Operation::Install),
            "Could not verify user CA trust"
        );
        Ok(out)
    });
    if let Err(error) = result {
        // Some versions change the token before compatibility-bundle refresh fails.
        if operation == Operation::Install {
            match user_has(id, false).and_then(|present| {
                if present {
                    change(Operation::Remove)?;
                }
                ensure!(
                    !user_has(id, false)?,
                    "User trust rollback could not be verified"
                );
                Ok(())
            }) {
                Ok(()) => {}
                Err(rollback) => bail!("{error:#}; user trust rollback incomplete: {rollback:#}"),
            }
        }
        return Err(error);
    }
    result.map(Some)
}

struct MachineStore<'a> {
    managed: &'a Path,
    bundle: &'a Path,
}

fn read_managed(path: &Path) -> Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "Managed CA path is not a regular file"
    );
    cert_bytes(path).map(Some)
}

impl MachineStore<'_> {
    fn standard() -> MachineStore<'static> {
        MachineStore {
            managed: Path::new(MANAGED),
            bundle: Path::new(BUNDLE),
        }
    }

    fn add_file(&self, bytes: &[u8]) -> Result<()> {
        let scratch = Scratch::new(self.managed.parent().context("Missing CA directory")?)?;
        let file = scratch.0.join("new");
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .open(&file)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::hard_link(file, self.managed)
            .context("Could not install the managed CA without overwriting an existing file")
    }

    fn change(&self, op: Operation, bytes: &[u8], refresh: impl Fn() -> Result<()>) -> Result<()> {
        let id = fingerprint(bytes)?;
        let before = read_managed(self.managed)?;
        if let Some(existing) = &before {
            ensure!(
                fingerprint(existing)? == id,
                "Managed certificate path contains a different certificate; no changes made"
            );
        }
        let was_trusted = bundle_contains(self.bundle, id)?;
        if (op == Operation::Install && before.is_some() && was_trusted)
            || (op == Operation::Remove && before.is_none() && !was_trusted)
        {
            return Ok(());
        }
        ensure!(
            op != Operation::Remove || before.is_some(),
            "This certificate is trusted via another system entry; no files were removed"
        );
        let created = op == Operation::Install && before.is_none();
        if created {
            self.add_file(bytes)?;
        }
        if op == Operation::Remove {
            fs::remove_file(self.managed)?;
        }
        let updated = refresh().and_then(|()| {
            ensure!(
                bundle_contains(self.bundle, id)? == (op == Operation::Install),
                "System CA bundle did not reflect the requested change"
            );
            Ok(())
        });
        if let Err(error) = updated {
            let rollback = (|| -> Result<()> {
                if created {
                    let active = read_managed(self.managed)?
                        .context("Managed CA disappeared during rollback")?;
                    ensure!(fingerprint(&active)? == id, "Managed CA changed externally");
                    fs::remove_file(self.managed)?;
                } else if op == Operation::Remove {
                    self.add_file(before.as_deref().context("Missing original CA")?)?;
                }
                refresh()?;
                ensure!(
                    bundle_contains(self.bundle, id)? == was_trusted,
                    "System CA rollback could not be verified"
                );
                Ok(())
            })();
            return match rollback {
                Ok(()) => Err(error),
                Err(rollback) => {
                    Err(error.context(format!("System CA rollback incomplete: {rollback:#}")))
                }
            };
        }
        Ok(())
    }
}

pub(super) fn helper() -> Option<Result<()>> {
    let mut args = std::env::args_os().skip(1);
    let arg = args.next()?;
    let op = [Operation::Install, Operation::Remove]
        .into_iter()
        .find(|op| arg == op.flag())?;
    Some((|| {
        ensure!(args.next().is_none() && effective_root()?, "Fixed Ubuntu CA helper requires administrator authorization and no additional arguments");
        ensure!(
            Path::new(UPDATE).is_file(),
            "Missing {UPDATE}; install ca-certificates"
        );
        let mut bytes = Vec::new();
        std::io::stdin()
            .lock()
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= LIMIT, "CA certificate is too large");
        let store = MachineStore::standard();
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open("/usr/local/share/ca-certificates/.xget-proxy.lock")?;
        lock.lock()?;
        store.change(op, &bytes, || {
            let output = Command::new(UPDATE)
                .arg("--fresh")
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL", "C")
                .output()?;
            ensure!(
                output.status.success(),
                "update-ca-certificates failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
            Ok(())
        })
    })())
}

fn machine_change(op: Operation, bytes: &[u8], id: Fingerprint) -> Result<Option<String>> {
    let store = MachineStore::standard();
    if op == Operation::Remove
        && read_managed(store.managed)?.is_none()
        && !bundle_contains(store.bundle, id)?
    {
        return Ok(None);
    }
    const HELPER: &str = "/usr/bin/xget-proxy";
    ensure!(
        Path::new("/usr/bin/pkexec").is_file(),
        "Missing pkexec; install the pkexec package"
    );
    ensure!(
        Path::new(HELPER).is_file(),
        "Install the Ubuntu .deb to enable the fixed system CA helper at {HELPER}"
    );
    let mut child = Command::new("/usr/bin/pkexec")
        .args([HELPER, op.flag()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Could not launch pkexec")?;
    let write = child.stdin.take().expect("piped stdin").write_all(bytes);
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success(),
        "Ubuntu CA helper failed (authorization may have been cancelled): {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    write?;
    ensure!(
        bundle_contains(store.bundle, id)? == (op == Operation::Install),
        "Could not verify system CA trust after authorization"
    );
    Ok(Some(String::new()))
}

pub(super) fn change(path: &Path, machine: bool, op: Operation) -> Result<Option<String>> {
    if op == Operation::Remove && !path.try_exists()? {
        return Ok(None);
    }
    let bytes = cert_bytes(path)?;
    let id = fingerprint(&bytes)?;
    if machine {
        machine_change(op, &bytes, id)
    } else {
        user_change(op, &bytes, id)
    }
}

pub(super) fn installed(path: &Path, machine: bool, include_non_anchor: bool) -> Result<bool> {
    if !path.try_exists()? {
        return Ok(false);
    }
    let id = fingerprint(&cert_bytes(path)?)?;
    if machine {
        let store = MachineStore::standard();
        if include_non_anchor {
            if let Some(bytes) = read_managed(store.managed)? {
                if fingerprint(&bytes)? == id {
                    return Ok(true);
                }
            }
        }
        bundle_contains(store.bundle, id)
    } else {
        let (supported, _) = user_inventory()?;
        if !supported {
            return Ok(false);
        }
        user_has(id, !include_non_anchor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate() -> Vec<u8> {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap()
            .pem()
            .into_bytes()
    }

    #[test]
    fn user_install_refuses_to_use_system_or_ambiguous_writable_token() {
        let system = "module: p11-kit-trust\n    token: System Trust\n        flags:\n            write-protected\n";
        let user = "    token: User Trust\n        flags:\n            token-initialized\n";
        assert_eq!(user_token_inventory(system), (false, false));
        assert_eq!(
            user_token_inventory(&format!("{system}{user}")),
            (true, true)
        );
        assert_eq!(
            user_token_inventory(&format!(
                "{system}{user}    token: Another\n        flags:\n"
            )),
            (true, false)
        );
    }

    #[test]
    fn machine_change_never_removes_a_different_certificate_with_the_same_subject() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let managed = scratch.0.join("managed.crt");
        let bundle = scratch.0.join("bundle.pem");
        let first = certificate();
        let second = certificate();
        fs::write(&managed, &first).unwrap();
        fs::write(&bundle, &first).unwrap();
        let store = MachineStore {
            managed: &managed,
            bundle: &bundle,
        };
        assert!(!bundle_contains(&bundle, fingerprint(&second).unwrap()).unwrap());
        let err = store
            .change(Operation::Remove, &second, || {
                panic!("must not run refresh")
            })
            .unwrap_err();
        assert!(err.to_string().contains("different certificate"));
        assert_eq!(fs::read(&managed).unwrap(), first);
    }

    #[test]
    fn system_ca_refresh_failure_rolls_back_created_file_and_bundle() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let managed = scratch.0.join("managed.crt");
        let bundle = scratch.0.join("bundle.pem");
        let cert = certificate();
        fs::write(&bundle, "").unwrap();
        let store = MachineStore {
            managed: &managed,
            bundle: &bundle,
        };
        let result = store.change(Operation::Install, &cert, || {
            if managed.exists() {
                fs::write(&bundle, &cert)?;
                bail!("simulated hook failure");
            }
            fs::write(&bundle, "")?;
            Ok(())
        });
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("simulated hook failure"));
        assert!(!managed.exists());
        assert!(!bundle_contains(&bundle, fingerprint(&cert).unwrap()).unwrap());
    }
}
