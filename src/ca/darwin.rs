fn matching_sha1(output: &str, wanted: &str) -> Option<String> {
    let mut matched = false;
    for line in output.lines() {
        if let Some(hash) = line.strip_prefix("SHA-256 hash:") {
            matched = hash.trim().eq_ignore_ascii_case(wanted);
        } else if let Some(hash) = line.strip_prefix("SHA-1 hash:") {
            let hash = hash.trim();
            if matched && hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(hash.to_ascii_uppercase());
            }
            matched = false;
        }
    }
    None
}

fn is_root_trust(plist: &str) -> bool {
    let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(plist) else { return false };
    entries.is_empty() || (entries.len() == 1 && entries[0].as_object().is_some_and(|entry|
        entry.len() == 1 && entry.get("kSecTrustSettingsResult").and_then(|v| v.as_u64()) == Some(1)))
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{is_root_trust, matching_sha1};
    use crate::macos::{change_system_ca, read_tool};
    use anyhow::{ensure, Context, Result};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::{Path, PathBuf};

    const SECURITY: &str = "/usr/bin/security";
    const SYSTEM: &str = "/Library/Keychains/System.keychain";

    fn keychain(machine: bool) -> Result<String> {
        if machine { return Ok(SYSTEM.into()); }
        dirs::home_dir().context("Cannot determine the macOS user home folder")?
            .join("Library/Keychains/login.keychain-db").into_os_string().into_string()
            .map_err(|_| anyhow::anyhow!("Login keychain path is not UTF-8"))
    }

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Result<Self> {
            let path = std::env::temp_dir().join(format!("xget-ca-{:032x}", rand::random::<u128>()));
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn certificate(path: &Path) -> Result<(String, String)> {
        let pem = fs::read_to_string(path).with_context(|| format!("Cannot read {}", path.display()))?;
        let mut bytes = pem.as_bytes();
        let der = rustls_pemfile::certs(&mut bytes).collect::<std::io::Result<Vec<_>>>()?;
        ensure!(der.len() == 1, "Expected one Root CA certificate");
        // Reconstruct from the parsed cert to avoid passing unrelated data to the privileged tool.
        ensure!(pem.trim_start().starts_with("-----BEGIN CERTIFICATE-----") &&
            pem.trim_end().ends_with("-----END CERTIFICATE-----") && pem.matches("-----BEGIN ").count() == 1,
            "CA file must contain only a PEM certificate");
        Ok((pem, format!("{:X}", Sha256::digest(der[0].as_ref()))))
    }

    fn trust_entry(sha1: &str, machine: bool, scratch: &Scratch) -> Result<Option<String>> {
        let exported = scratch.0.join("trust.plist");
        let path = exported.to_str().context("Temporary path is not UTF-8")?;
        let mut args = vec!["trust-settings-export"];
        if machine { args.push("-d"); }
        args.push(path);
        if let Err(error) = read_tool(SECURITY, &args) {
            if format!("{error:#}").to_ascii_lowercase().contains("no trust settings") {
                return Ok(None);
            }
            return Err(error);
        }
        let trust_list = read_tool("/usr/bin/plutil", &["-extract", "trustList", "xml1", "-o", "-", path])?;
        let record_key = format!("<key>{sha1}</key>");
        if !trust_list.lines().any(|line| line.trim() == record_key) {
            return Ok(None);
        }
        let key = format!("trustList.{sha1}");
        let record = read_tool("/usr/bin/plutil", &["-extract", &key, "xml1", "-o", "-", path])?;
        // A per-certificate record without trustSettings means unrestricted root trust.
        if !record.contains("<key>trustSettings</key>") {
            return Ok(Some("[]".into()));
        }
        let settings = format!("{key}.trustSettings");
        // Some restricted policies contain binary fields not convertible to JSON.
        // They still count as an existing entry for removal, but not as root trust.
        Ok(Some(read_tool("/usr/bin/plutil", &["-extract", &settings, "json", "-o", "-", path])
            .unwrap_or_else(|_| "null".into())))
    }

    pub(crate) fn installed(path: &Path, machine: bool) -> Result<bool> {
        let (_, sha256) = certificate(path)?;
        let chain = keychain(machine)?;
        let listed = read_tool(SECURITY, &["find-certificate", "-a", "-Z", &chain])?;
        let Some(sha1) = matching_sha1(&listed, &sha256) else { return Ok(false) };
        Ok(trust_entry(&sha1, machine, &Scratch::new()?)?.is_some_and(|entry| is_root_trust(&entry)))
    }

    pub(crate) fn install(path: &Path, machine: bool) -> Result<String> {
        let (pem, _) = certificate(path)?;
        if installed(path, machine).unwrap_or(false) { return Ok(String::new()); }
        let output = if machine {
            change_system_ca(&pem, None)?
        } else {
            let scratch = Scratch::new()?;
            let cert = scratch.0.join("ca.pem");
            fs::write(&cert, pem)?;
            read_tool(SECURITY, &["add-trusted-cert", "-r", "trustRoot", "-k", &keychain(false)?,
                cert.to_str().context("Temporary path is not UTF-8")?])?
        };
        ensure!(installed(path, machine)?, "Certificate trust could not be verified in the selected keychain");
        Ok(output)
    }

    pub(crate) fn has_trust_entry(path: &Path, machine: bool) -> Result<bool> {
        let sha1 = certificate_sha1(path)?;
        Ok(trust_entry(&sha1, machine, &Scratch::new()?)?.is_some())
    }

    fn certificate_sha1(path: &Path) -> Result<String> {
        let scratch = Scratch::new()?;
        let der = scratch.0.join("ca.der");
        let (pem, _) = certificate(path)?;
        let cert = rustls_pemfile::certs(&mut pem.as_bytes()).next().context("Missing Root CA")??;
        fs::write(&der, cert.as_ref())?;
        let hash = read_tool("/usr/bin/shasum", &["-a", "1", der.to_str().context("Temporary path is not UTF-8")?])?;
        let hex = hash.split_whitespace().next().context("Missing certificate SHA-1")?;
        ensure!(hex.len() == 40 && hex.bytes().all(|b| b.is_ascii_hexdigit()), "Invalid certificate SHA-1");
        Ok(hex.to_ascii_uppercase())
    }

    pub(crate) fn uninstall(path: &Path, machine: bool) -> Result<Option<String>> {
        let (pem, sha256) = certificate(path)?;
        let chain = keychain(machine)?;
        let listed = read_tool(SECURITY, &["find-certificate", "-a", "-Z", &chain])?;
        let matching = matching_sha1(&listed, &sha256);
        let sha1 = match &matching {
            Some(sha1) => sha1.clone(),
            None => certificate_sha1(path)?,
        };
        let trusted = trust_entry(&sha1, machine, &Scratch::new()?)?.is_some();
        if !trusted && matching.is_none() { return Ok(None); }
        if machine {
            return change_system_ca(&pem, Some((&sha256, trusted, matching.is_some()))).map(Some);
        }
        if trusted {
            let scratch = Scratch::new()?;
            let cert = scratch.0.join("ca.pem");
            fs::write(&cert, pem)?;
            read_tool(SECURITY, &["remove-trusted-cert", cert.to_str().context("Temporary path is not UTF-8")?])?;
        }
        if matching.is_some() {
            read_tool(SECURITY, &["delete-certificate", "-Z", &sha256, &chain]).map(Some)
        } else {
            Ok(Some(String::new()))
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) use platform::{has_trust_entry, install, installed, uninstall};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_sha256_match_supplies_trust_settings_key() {
        let wrong = "A".repeat(64);
        let wanted = "B".repeat(64);
        let text = format!("SHA-256 hash: {wrong}\nSHA-1 hash: {}\n    \"alis\"<blob>=\"Xget Local Proxy Root CA\"\nSHA-256 hash: {wanted}\nSHA-1 hash: {}\n", "C".repeat(40), "D".repeat(40));
        assert_eq!(matching_sha1(&text, &wanted), Some("D".repeat(40)));
        assert_eq!(matching_sha1(&text, &"E".repeat(64)), None);
    }

    #[test]
    fn restricted_or_denied_trust_does_not_count_as_root_trust() {
        assert!(is_root_trust("[]"));
        assert!(is_root_trust(r#"[{"kSecTrustSettingsResult":1}]"#));
        assert!(!is_root_trust(r#"[{"kSecTrustSettingsResult":3}]"#));
        assert!(!is_root_trust(r#"[{"kSecTrustSettingsResult":1,"kSecTrustSettingsPolicy":"ssl"}]"#));
    }
}
