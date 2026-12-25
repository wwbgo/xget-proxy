use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams,
    CrlDistributionPoint, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use rustls::server::{
    ClientHello, ProducesTickets, ResolvesServerCert, ServerSessionMemoryCache,
    StoresServerSessions,
};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, RwLock};
use time::{Duration, OffsetDateTime};
use tracing::{debug, warn};

#[cfg(any(target_os = "macos", test))]
mod darwin;
#[cfg(target_os = "linux")]
mod linux;

pub const CA_CERT_FILENAME: &str = "ca.crt";
pub const CA_KEY_FILENAME: &str = "ca.key";
pub const CA_COMMON_NAME: &str = "Xget Local Proxy Root CA";
pub const CA_CRL_PATH: &str = "/ca.crl";

/// Format the local HTTP CRL Distribution Point URL for a bound proxy listener address.
pub fn crl_url_for_addr(addr: SocketAddr) -> String {
    let ip = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    match (ip, addr.port()) {
        (IpAddr::V4(v4), 80) => format!("http://{v4}{CA_CRL_PATH}"),
        (IpAddr::V6(v6), 80) => format!("http://[{v6}]{CA_CRL_PATH}"),
        (IpAddr::V4(v4), port) => format!("http://{v4}:{port}{CA_CRL_PATH}"),
        (IpAddr::V6(v6), port) => format!("http://[{v6}]:{port}{CA_CRL_PATH}"),
    }
}

const MAX_LEAF_CACHE_ENTRIES: usize = 512;

struct CachedLeaf {
    certified: Arc<CertifiedKey>,
    not_before: OffsetDateTime,
    refresh_after: OffsetDateTime,
}

struct CachedCrl {
    der: Bytes,
    this_update: OffsetDateTime,
    refresh_after: OffsetDateTime,
}

#[derive(Default)]
struct CrlCacheState {
    cached: Option<CachedCrl>,
    last_crl_number: u64,
}

fn compute_sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

pub struct CertAuthority {
    ca_dir: PathBuf,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_fingerprint: String,
    ca_cert: Certificate,
    ca_key: KeyPair,
    cache: DashMap<(String, Vec<String>), CachedLeaf>,
    crl_cache: RwLock<CrlCacheState>,
    ticketer: Arc<dyn ProducesTickets>,
    session_storage: Arc<dyn StoresServerSessions>,
}

impl std::fmt::Debug for CertAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertAuthority")
            .field("ca_dir", &self.ca_dir)
            .field("cached_hosts", &self.cache.len())
            .finish()
    }
}

impl CertAuthority {
    pub fn cert_path_in(dir: &Path) -> PathBuf {
        dir.join(CA_CERT_FILENAME)
    }

    pub fn key_path_in(dir: &Path) -> PathBuf {
        dir.join(CA_KEY_FILENAME)
    }

    pub fn cert_path(&self) -> PathBuf {
        Self::cert_path_in(&self.ca_dir)
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn sha256_fingerprint(&self) -> String {
        self.ca_fingerprint.clone()
    }

    /// Load existing CA from `dir`, or generate a new one if missing.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let cert_path = Self::cert_path_in(dir);
        let key_path = Self::key_path_in(dir);
        let cert_exists = cert_path.try_exists()?;
        let key_exists = key_path.try_exists()?;
        if cert_exists && key_exists {
            Self::load(dir)
        } else {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            anyhow::ensure!(!cert_exists && !key_exists,
                "The local Root CA is incomplete. Restore the missing file, or remove the old trust before running ca init --force.");
            Self::generate_and_save(dir)
        }
    }

    /// Generate a brand new Root CA and write `ca.crt` and `ca.key` to `dir`.
    pub fn generate_and_save(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create CA directory {}", dir.display()))?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, CA_COMMON_NAME);
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Xget Local Proxy");
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(3650);

        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .context("failed to generate Root CA ECDSA P-256 keypair")?;
        let ca_cert = params
            .self_signed(&ca_key)
            .context("failed to self-sign Root CA certificate")?;

        let ca_cert_pem = ca_cert.pem();
        let ca_key_pem = ca_key.serialize_pem();
        let ca_cert_der = ca_cert.der().clone();

        let cert_path = Self::cert_path_in(dir);
        let key_path = Self::key_path_in(dir);
        fs::write(&cert_path, &ca_cert_pem)
            .with_context(|| format!("failed to write {}", cert_path.display()))?;
        write_private_key(&key_path, &ca_key_pem)
            .with_context(|| format!("failed to write {}", key_path.display()))?;

        let ca_fingerprint = compute_sha256_fingerprint(ca_cert_der.as_ref());
        let ticketer = rustls::crypto::ring::Ticketer::new()
            .map_err(|e| anyhow!("failed to initialize TLS session ticketer: {e}"))?;
        let session_storage = ServerSessionMemoryCache::new(512);
        Ok(Self {
            ca_dir: dir.to_path_buf(),
            ca_cert_pem,
            ca_cert_der,
            ca_fingerprint,
            ca_cert,
            ca_key,
            cache: DashMap::new(),
            crl_cache: RwLock::new(CrlCacheState::default()),
            ticketer,
            session_storage,
        })
    }

    /// Load an existing Root CA from `dir`.
    pub fn load(dir: &Path) -> Result<Self> {
        let cert_path = Self::cert_path_in(dir);
        let key_path = Self::key_path_in(dir);

        let ca_cert_pem = fs::read_to_string(&cert_path)
            .with_context(|| format!("failed to read CA cert {}", cert_path.display()))?;
        let ca_key_pem = fs::read_to_string(&key_path)
            .with_context(|| format!("failed to read CA key {}", key_path.display()))?;

        let mut reader = std::io::Cursor::new(ca_cert_pem.as_bytes());
        let ca_cert_der = rustls_pemfile::certs(&mut reader)
            .next()
            .ok_or_else(|| anyhow!("no certificate found in {}", cert_path.display()))?
            .context("failed to parse CA certificate PEM")?;

        let ca_key = KeyPair::from_pem(&ca_key_pem).context("failed to parse CA private key PEM")?;
        let params = CertificateParams::from_ca_cert_pem(&ca_cert_pem)
            .context("failed to parse CA cert params from PEM")?;
        let ca_cert = params
            .self_signed(&ca_key)
            .context("failed to reconstruct CA signing handle")?;

        let ca_fingerprint = compute_sha256_fingerprint(ca_cert_der.as_ref());
        let ticketer = rustls::crypto::ring::Ticketer::new()
            .map_err(|e| anyhow!("failed to initialize TLS session ticketer: {e}"))?;
        let session_storage = ServerSessionMemoryCache::new(512);
        Ok(Self {
            ca_dir: dir.to_path_buf(),
            ca_cert_pem,
            ca_cert_der,
            ca_fingerprint,
            ca_cert,
            ca_key,
            cache: DashMap::new(),
            crl_cache: RwLock::new(CrlCacheState::default()),
            ticketer,
            session_storage,
        })
    }

    /// Return a valid DER-encoded X.509 v2 CRL signed by this Root CA, regenerating automatically
    /// before expiry or after backward clock adjustments so long-running proxies never serve
    /// stale or not-yet-valid revocation lists.
    pub fn crl_der(&self) -> Result<Bytes> {
        let now = OffsetDateTime::now_utc();
        if let Some(cached) = self.crl_cache.read().unwrap().cached.as_ref() {
            if now >= cached.this_update && now < cached.refresh_after {
                return Ok(cached.der.clone());
            }
        }

        let mut guard = self.crl_cache.write().unwrap();
        let now = OffsetDateTime::now_utc();
        if let Some(cached) = guard.cached.as_ref() {
            if now >= cached.this_update && now < cached.refresh_after {
                return Ok(cached.der.clone());
            }
        }

        let candidate = now.unix_timestamp().max(1) as u64;
        let crl_number = candidate.max(guard.last_crl_number.saturating_add(1));
        let this_update = now - Duration::hours(1);

        let crl = CertificateRevocationListParams {
            this_update,
            next_update: now + Duration::days(7),
            crl_number: SerialNumber::from(crl_number),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: self.ca_cert.params().key_identifier_method.clone(),
        }
        .signed_by(&self.ca_cert, &self.ca_key)
        .context("failed to sign local CA CRL")?;

        let der = Bytes::from(crl.der().to_vec());
        guard.last_crl_number = crl_number;
        guard.cached = Some(CachedCrl {
            der: der.clone(),
            this_update,
            refresh_after: now + Duration::hours(24),
        });
        Ok(der)
    }

    /// Get cached leaf `CertifiedKey` for `host`, or mint a fresh one signed by this Root CA.
    pub fn get_or_issue(&self, raw_host: &str) -> Result<Arc<CertifiedKey>> {
        self.get_or_issue_with_crl(raw_host, &[])
    }

    /// Get cached leaf `CertifiedKey` for `host` with optional CRL Distribution Point URIs.
    pub fn get_or_issue_with_crl(
        &self,
        raw_host: &str,
        crl_urls: &[String],
    ) -> Result<Arc<CertifiedKey>> {
        let host = raw_host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() {
            return Err(anyhow!("cannot mint certificate for empty hostname"));
        }

        let now = OffsetDateTime::now_utc();
        let normalized_crl_urls = normalize_crl_urls(crl_urls);
        let cache_key = (host.clone(), normalized_crl_urls.clone());
        if let Some(existing) = self.cache.get(&cache_key) {
            if now >= existing.not_before && now < existing.refresh_after {
                return Ok(existing.certified.clone());
            }
        }

        let mut params = CertificateParams::new(vec![host.clone()])
            .with_context(|| format!("invalid SAN hostname: {}", host))?;
        params.is_ca = IsCa::NoCa;
        params.use_authority_key_identifier_extension = true;
        params.key_identifier_method = KeyIdMethod::Sha256;
        // RFC 5480: ECDSA TLS server certificates use digitalSignature only (not RSA keyEncipherment).
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        if !normalized_crl_urls.is_empty() {
            params.crl_distribution_points = vec![CrlDistributionPoint {
                uris: normalized_crl_urls.clone(),
            }];
        }
        let not_before = now - Duration::days(1);
        params.not_before = not_before;
        params.not_after = now + Duration::days(365);
        params.distinguished_name.push(DnType::CommonName, &host);

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .context("failed to generate leaf keypair")?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("failed to sign leaf cert for {}", host))?;

        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
            .map_err(|e| anyhow!("failed to build rustls signing key: {:?}", e))?;

        let chain = vec![leaf_cert.der().clone(), self.ca_cert_der.clone()];
        let certified = Arc::new(CertifiedKey::new(chain, signing_key));
        if self.cache.len() >= MAX_LEAF_CACHE_ENTRIES {
            self.cache
                .retain(|_, entry| now >= entry.not_before && now < entry.refresh_after);
            if self.cache.len() >= MAX_LEAF_CACHE_ENTRIES {
                self.cache.clear();
            }
        }
        self.cache.insert(
            cache_key,
            CachedLeaf {
                certified: certified.clone(),
                not_before,
                refresh_after: now + Duration::days(180),
            },
        );
        debug!(host = %host, crl_urls = ?normalized_crl_urls, "minted dynamic leaf TLS certificate");
        Ok(certified)
    }

    /// Build a `rustls::ServerConfig` that dynamically mints leaf certs from SNI (for Mode B).
    pub fn build_sni_server_config(self: &Arc<Self>) -> Result<Arc<rustls::ServerConfig>> {
        self.build_sni_server_config_with_crl(Vec::new())
    }

    /// Build a `rustls::ServerConfig` that dynamically mints leaf certs from SNI with CDP URIs.
    pub fn build_sni_server_config_with_crl(
        self: &Arc<Self>,
        crl_urls: Vec<String>,
    ) -> Result<Arc<rustls::ServerConfig>> {
        let resolver = Arc::new(SniHostResolver {
            ca: self.clone(),
            crl_urls: normalize_crl_urls(&crl_urls),
        });
        let mut cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        cfg.ticketer = self.ticketer.clone();
        cfg.session_storage = self.session_storage.clone();
        Ok(Arc::new(cfg))
    }

    /// Build a `rustls::ServerConfig` for a CONNECT tunnel where we already know `fallback_host`.
    pub fn build_connect_server_config(
        self: &Arc<Self>,
        fallback_host: String,
    ) -> Result<Arc<rustls::ServerConfig>> {
        self.build_connect_server_config_with_crl(fallback_host, Vec::new())
    }

    /// Build a `rustls::ServerConfig` for a CONNECT tunnel with CDP URIs embedded in minted certs.
    pub fn build_connect_server_config_with_crl(
        self: &Arc<Self>,
        fallback_host: String,
        crl_urls: Vec<String>,
    ) -> Result<Arc<rustls::ServerConfig>> {
        let resolver = Arc::new(FallbackHostResolver {
            ca: self.clone(),
            fallback_host,
            crl_urls: normalize_crl_urls(&crl_urls),
        });
        let mut cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        cfg.ticketer = self.ticketer.clone();
        cfg.session_storage = self.session_storage.clone();
        Ok(Arc::new(cfg))
    }
}

pub(crate) fn normalize_crl_urls(crl_urls: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in crl_urls {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !out.iter().any(|u| u == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

impl ResolvesServerCert for CertAuthority {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello.server_name()?;
        match self.get_or_issue(host) {
            Ok(ck) => Some(ck),
            Err(e) => {
                warn!(host = %host, error = %e, "failed to issue leaf certificate");
                None
            }
        }
    }
}

#[derive(Debug)]
struct SniHostResolver {
    ca: Arc<CertAuthority>,
    crl_urls: Vec<String>,
}

impl ResolvesServerCert for SniHostResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello.server_name()?;
        match self.ca.get_or_issue_with_crl(host, &self.crl_urls) {
            Ok(ck) => Some(ck),
            Err(e) => {
                warn!(host = %host, error = %e, "failed to issue leaf certificate");
                None
            }
        }
    }
}

#[derive(Debug)]
struct FallbackHostResolver {
    ca: Arc<CertAuthority>,
    fallback_host: String,
    crl_urls: Vec<String>,
}

impl ResolvesServerCert for FallbackHostResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello
            .server_name()
            .unwrap_or(&self.fallback_host);
        match self.ca.get_or_issue_with_crl(host, &self.crl_urls) {
            Ok(ck) => Some(ck),
            Err(e) => {
                warn!(host = %host, error = %e, "failed to issue leaf certificate");
                None
            }
        }
    }
}

fn write_private_key(path: &Path, pem: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new().create(true).write(true).mode(0o600).open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.set_len(0)?;
        file.write_all(pem.as_bytes())
    }
    #[cfg(not(unix))]
    { fs::write(path, pem) }
}

fn silent_command(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Install Root CA into Windows Trusted Root Certification Authorities store via `certutil`.
/// By default uses CurrentUser store (`-user`), which requires NO Administrator privileges.
pub fn install_windows_root_ca(cert_path: &Path, machine_store: bool) -> Result<String> {
    if !cfg!(windows) {
        return Err(anyhow!(
            "automatic OS CA install is only implemented for Windows; import {} manually",
            cert_path.display()
        ));
    }

    let mut cmd = silent_command("certutil");
    if !machine_store {
        cmd.arg("-user");
    }
    cmd.arg("-addstore").arg("Root").arg(cert_path);

    let out = cmd.output().context("failed to invoke certutil.exe")?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        return Err(anyhow!(
            "certutil -addstore failed (exit {:?}):\n{}\n{}",
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(stdout)
}

/// Remove Root CA from Windows Trusted Root store by Common Name.
pub fn uninstall_windows_root_ca(machine_store: bool) -> Result<String> {
    if !cfg!(windows) {
        return Err(anyhow!("automatic OS CA uninstall is only implemented for Windows"));
    }

    let mut cmd = silent_command("certutil");
    if !machine_store {
        cmd.arg("-user");
    }
    cmd.arg("-delstore").arg("Root").arg(CA_COMMON_NAME);

    let out = cmd.output().context("failed to invoke certutil.exe")?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        return Err(anyhow!(
            "certutil -delstore failed (exit {:?}):\n{}\n{}",
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(stdout)
}

/// Check if the Root CA is currently present in the Windows Trusted Root store.
pub fn is_installed_in_windows_store(machine_store: bool) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let mut cmd = silent_command("certutil");
    if !machine_store {
        cmd.arg("-user");
    }
    cmd.arg("-verifystore").arg("Root").arg(CA_COMMON_NAME);
    match cmd.output() {
        Ok(out) => out.status.success(),
        Err(_) => false,
    }
}

pub fn trust_store_name(machine: bool) -> &'static str {
    match (cfg!(windows), cfg!(target_os = "macos"), machine) {
        (true, _, false) => "Windows CurrentUser Trusted Root store",
        (true, _, true) => "Windows LocalMachine Trusted Root store",
        (_, true, false) => "macOS login keychain (user trust)",
        (_, true, true) => "macOS System keychain (admin trust)",
        _ if cfg!(target_os = "linux") && machine => "Ubuntu system CA trust store",
        _ if cfg!(target_os = "linux") => "Ubuntu user p11-kit trust store",
        _ => "OS trust store (not supported)",
    }
}

pub fn install_root_ca(cert_path: &Path, machine: bool) -> Result<String> {
    #[cfg(target_os = "macos")]
    { darwin::install(cert_path, machine) }
    #[cfg(target_os = "linux")]
    { linux::change(cert_path, machine, linux::Operation::Install).map(Option::unwrap_or_default) }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    { install_windows_root_ca(cert_path, machine) }
}

pub fn rotate_root_ca(dir: &Path) -> Result<CertAuthority> {
    rotate_ca_with_check(dir, |cert_path| {
        #[cfg(target_os = "macos")]
        for machine in [false, true] {
            if darwin::has_trust_entry(cert_path, machine)
                .with_context(|| format!("Cannot verify existing Root CA trust in {}", trust_store_name(machine)))? {
                let command = if machine { "xget-proxy ca uninstall --machine" } else { "xget-proxy ca uninstall" };
                return Err(anyhow!("Existing Root CA has trust settings in {}. Run `{command}` before rotating it.", trust_store_name(machine)));
            }
        }
        #[cfg(target_os = "linux")]
        for machine in [false, true] {
            if linux::installed(cert_path, machine, true)
                .with_context(|| format!("Cannot verify existing Root CA trust in {}", trust_store_name(machine)))? {
                let flag = if machine { " --machine" } else { "" };
                return Err(anyhow!("Remove the existing trust in {} with `xget-proxy ca uninstall{flag}` before rotating", trust_store_name(machine)));
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let _ = cert_path;
        Ok(())
    })
}

fn rotate_ca_with_check(dir: &Path, check: impl FnOnce(&Path) -> Result<()>) -> Result<CertAuthority> {
    let cert_path = CertAuthority::cert_path_in(dir);
    if cert_path.try_exists()? {
        check(&cert_path)?;
    }
    CertAuthority::generate_and_save(dir)
}

pub fn uninstall_root_ca(cert_path: &Path, machine: bool) -> Result<Option<String>> {
    #[cfg(target_os = "macos")]
    { darwin::uninstall(cert_path, machine) }
    #[cfg(target_os = "linux")]
    { linux::change(cert_path, machine, linux::Operation::Remove) }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    { let _ = cert_path; uninstall_windows_root_ca(machine).map(Some) }
}

pub fn is_root_ca_installed(cert_path: &Path, machine: bool) -> bool {
    root_ca_status(cert_path, machine).unwrap_or(false)
}

pub fn root_ca_status(cert_path: &Path, machine: bool) -> Result<bool> {
    #[cfg(target_os = "macos")]
    { darwin::installed(cert_path, machine) }
    #[cfg(target_os = "linux")]
    { linux::installed(cert_path, machine, false) }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    { let _ = cert_path; Ok(is_installed_in_windows_store(machine)) }
}

#[doc(hidden)]
#[cfg(target_os = "linux")]
pub fn linux_ca_helper() -> Option<Result<()>> {
    linux::helper()
}

pub fn format_client_setup_hints(cert_path: &Path, proxy_addr: &str) -> String {
    let p = cert_path.display();
    if !cfg!(windows) {
        let cert = crate::shell_quote(&p.to_string());
        let proxy = crate::shell_quote(&format!("http://{proxy_addr}"));
        return format!(r#"CA certificate: {p}
Use the OS trust store where your client supports it. Otherwise explicitly point the client at the local certificate:
  curl --cacert {cert} --proxy {proxy} https://github.com/
  git -c http.sslCAInfo={cert} -c http.proxy={proxy} ls-remote https://github.com/xixu-me/xget.git HEAD
  export NODE_EXTRA_CA_CERTS={cert}
  export SSL_CERT_FILE={cert}
  export REQUESTS_CA_BUNDLE={cert}
  export PIP_CERT={cert}
  export CURL_CA_BUNDLE={cert}
  export UV_NATIVE_TLS=true
For Mode A (Forward Proxy), also set:
  export HTTPS_PROXY={proxy} HTTP_PROXY={proxy} http_proxy={proxy}
Or configure the system PAC at http://{proxy_addr}/proxy.pac
"#);
    }
    format!(
        r#"=== Third-party tool TLS & proxy hints ===
CA Certificate: {p}

1. Git for Windows (use the Windows certificate store for this command):
   git -c http.sslBackend=schannel -c http.proxy=http://{proxy_addr} ls-remote https://github.com/xixu-me/xget.git HEAD

   Windows curl (Schannel build): use the default certificate checks first.
   If the revocation endpoint is unreachable, try `--ssl-revoke-best-effort` for that request only.

2. Node.js / npm / pnpm / Python (pip/requests) / OpenSSL-based CLI:
   PowerShell:
     $env:NODE_EXTRA_CA_CERTS="{p}"
     $env:SSL_CERT_FILE="{p}"
     $env:REQUESTS_CA_BUNDLE="{p}"
     $env:CURL_CA_BUNDLE="{p}"

3. Mode A (Forward Proxy) environment variables (not needed in Mode B --hosts):
   PowerShell:
     $env:HTTPS_PROXY="http://{proxy_addr}"
     $env:HTTP_PROXY="http://{proxy_addr}"
   Or configure Windows PAC URL:
     http://{proxy_addr}/proxy.pac
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::client::WebPkiServerVerifier;
    use rustls::RootCertStore;
    use rustls_pki_types::{ServerName, UnixTime};

    #[test]
    fn rotation_preserves_the_old_ca_when_trust_cannot_be_cleared() {
        let dir = std::env::temp_dir().join(format!("xget-ca-rotation-{:032x}", rand::random::<u128>()));
        CertAuthority::generate_and_save(&dir).unwrap();
        let old_cert = fs::read(CertAuthority::cert_path_in(&dir)).unwrap();
        let old_key = fs::read(CertAuthority::key_path_in(&dir)).unwrap();
        let result = rotate_ca_with_check(&dir, |_| Err(anyhow!("old CA is still trusted")));
        assert!(result.is_err());
        assert_eq!(fs::read(CertAuthority::cert_path_in(&dir)).unwrap(), old_cert);
        assert_eq!(fs::read(CertAuthority::key_path_in(&dir)).unwrap(), old_key);
        rotate_ca_with_check(&dir, |_| Ok(())).unwrap();
        assert_ne!(fs::read(CertAuthority::cert_path_in(&dir)).unwrap(), old_cert);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn crl_url_for_addr_formats_loopback_and_default_ports() {
        assert_eq!(
            crl_url_for_addr("127.0.0.1:17890".parse().unwrap()),
            "http://127.0.0.1:17890/ca.crl"
        );
        assert_eq!(
            crl_url_for_addr("127.0.0.2:80".parse().unwrap()),
            "http://127.0.0.2/ca.crl"
        );
        assert_eq!(
            crl_url_for_addr("0.0.0.0:17890".parse().unwrap()),
            "http://127.0.0.1:17890/ca.crl"
        );
        assert_eq!(
            crl_url_for_addr("[::1]:80".parse().unwrap()),
            "http://[::1]/ca.crl"
        );
        assert_eq!(
            crl_url_for_addr("[::]:17890".parse().unwrap()),
            "http://[::1]:17890/ca.crl"
        );
    }

    #[test]
    fn reloaded_ca_issues_cdp_leaf_and_verifiable_crl() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "xget_proxy_crl_test_{:032x}",
            rand::random::<u128>()
        ));
        let _ = fs::remove_dir_all(&dir);

        let _ca1 = CertAuthority::generate_and_save(&dir).unwrap();
        let ca2 = CertAuthority::load(&dir).unwrap();

        let crl_url = "http://127.0.0.1:17890/ca.crl".to_string();
        let other_crl_url = "http://127.0.0.2/ca.crl".to_string();
        let leaf_a = ca2
            .get_or_issue_with_crl("github.com", std::slice::from_ref(&crl_url))
            .unwrap();
        let leaf_b = ca2
            .get_or_issue_with_crl("github.com", std::slice::from_ref(&other_crl_url))
            .unwrap();

        // Leaf DER must embed the CDP URI and cache entries must be keyed by CRL URLs
        let leaf_a_der = leaf_a.cert[0].as_ref();
        let leaf_b_der = leaf_b.cert[0].as_ref();
        assert!(leaf_a_der.windows(crl_url.len()).any(|w| w == crl_url.as_bytes()));
        assert!(!leaf_a_der.windows(other_crl_url.len()).any(|w| w == other_crl_url.as_bytes()));
        assert!(leaf_b_der.windows(other_crl_url.len()).any(|w| w == other_crl_url.as_bytes()));
        assert_ne!(leaf_a_der, leaf_b_der);

        // Signed CRL must cryptographically verify with rustls WebPkiServerVerifier
        let crl_der = ca2.crl_der().unwrap();
        assert!(!crl_der.is_empty());
        // Cached second call returns identical bytes
        assert_eq!(ca2.crl_der().unwrap(), crl_der);

        let mut root_store = RootCertStore::empty();
        root_store.add(ca2.ca_cert_der.clone()).unwrap();
        let verifier = WebPkiServerVerifier::builder(Arc::new(root_store))
            .with_crls([rustls_pki_types::CertificateRevocationListDer::from(
                crl_der.to_vec(),
            )])
            .build()
            .unwrap();
        let server_name = ServerName::try_from("github.com").unwrap();
        verifier
            .verify_server_cert(
                &leaf_a.cert[0],
                &leaf_a.cert[1..],
                &server_name,
                &[],
                UnixTime::now(),
            )
            .expect("leaf cert must verify against reloaded Root CA with signed CRL");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crl_der_regenerates_when_clock_steps_before_this_update() {
        let dir = std::env::temp_dir().join(format!(
            "xget_proxy_crl_clock_test_{:032x}",
            rand::random::<u128>()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ca = CertAuthority::generate_and_save(&dir).unwrap();

        let first = ca.crl_der().unwrap();
        let first_num = ca.crl_cache.read().unwrap().last_crl_number;

        // Simulate a backward clock jump leaving cached this_update in the future.
        {
            let mut guard = ca.crl_cache.write().unwrap();
            guard.cached.as_mut().unwrap().this_update =
                OffsetDateTime::now_utc() + Duration::hours(2);
        }

        let second = ca.crl_der().unwrap();
        let second_num = ca.crl_cache.read().unwrap().last_crl_number;
        assert!(second_num > first_num, "regenerated CRL must advance crl_number");
        assert_ne!(second, first, "clock rollback must invalidate future-dated cached CRL");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaf_cache_refreshes_stale_entries_and_stays_bounded() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "xget_proxy_leaf_cache_test_{:032x}",
            rand::random::<u128>()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ca = CertAuthority::generate_and_save(&dir).unwrap();

        let first = ca.get_or_issue("github.com").unwrap();
        let key = ("github.com".to_string(), Vec::new());

        // Simulate nearing expiry -> must mint a fresh leaf certificate
        ca.cache.get_mut(&key).unwrap().refresh_after =
            OffsetDateTime::now_utc() - Duration::seconds(1);
        let refreshed = ca.get_or_issue("github.com").unwrap();
        assert_ne!(first.cert[0].as_ref(), refreshed.cert[0].as_ref());

        // Simulate backward clock jump -> must mint a fresh leaf certificate
        ca.cache.get_mut(&key).unwrap().not_before =
            OffsetDateTime::now_utc() + Duration::hours(2);
        let after_rollback = ca.get_or_issue("github.com").unwrap();
        assert_ne!(refreshed.cert[0].as_ref(), after_rollback.cert[0].as_ref());

        // Filling past MAX_LEAF_CACHE_ENTRIES must evict rather than grow unbounded
        for idx in 0..MAX_LEAF_CACHE_ENTRIES {
            let synthetic_key = (format!("host-{idx}.example"), Vec::new());
            ca.cache.insert(
                synthetic_key,
                CachedLeaf {
                    certified: after_rollback.clone(),
                    not_before: OffsetDateTime::now_utc() - Duration::days(1),
                    refresh_after: OffsetDateTime::now_utc() + Duration::days(180),
                },
            );
        }
        assert!(ca.cache.len() >= MAX_LEAF_CACHE_ENTRIES);
        let _ = ca.get_or_issue("overflow.example").unwrap();
        assert!(ca.cache.len() <= MAX_LEAF_CACHE_ENTRIES);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ca_roundtrip_and_leaf_verification() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "xget_proxy_ca_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let ca1 = CertAuthority::generate_and_save(&dir).unwrap();
        let fp1 = ca1.sha256_fingerprint();

        // Reload from disk to verify persisted CA can still sign valid leaf certs
        let ca2 = CertAuthority::load(&dir).unwrap();
        assert_eq!(fp1, ca2.sha256_fingerprint());

        let leaf = ca2.get_or_issue("github.com").unwrap();
        assert_eq!(leaf.cert.len(), 2);

        // Verify leaf cert against saved ca.crt using rustls WebPkiServerVerifier
        let mut root_store = RootCertStore::empty();
        root_store.add(ca2.ca_cert_der.clone()).unwrap();
        let verifier = WebPkiServerVerifier::builder(Arc::new(root_store))
            .build()
            .unwrap();
        let server_name = ServerName::try_from("github.com").unwrap();
        verifier
            .verify_server_cert(
                &leaf.cert[0],
                &leaf.cert[1..],
                &server_name,
                &[],
                UnixTime::now(),
            )
            .expect("leaf cert must verify against reloaded Root CA");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ecdsa_leaf_cert_sets_digital_signature_without_rsa_key_encipherment() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "xget_proxy_ku_test_{:032x}",
            rand::random::<u128>()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ca = CertAuthority::generate_and_save(&dir).unwrap();
        let leaf = ca.get_or_issue("github.com").unwrap();
        let der = leaf.cert[0].as_ref();

        // OID 2.5.29.15 (keyUsage) = 06 03 55 1d 0f
        // Extension value is OCTET STRING containing BIT STRING (tag 0x03).
        // For ECDSA (RFC 5480), keyUsage must set digitalSignature (bit 0 = 0x80) only,
        // without RSA-only keyEncipherment (bit 2 = 0x20).
        let ku_oid = [0x06, 0x03, 0x55, 0x1d, 0x0f];
        let pos = der
            .windows(ku_oid.len())
            .position(|w| w == ku_oid)
            .expect("leaf cert must contain KeyUsage extension");
        let window = &der[pos..der.len().min(pos + 24)];
        let bitstring_pos = window
            .windows(2)
            .position(|w| w[0] == 0x03 && (w[1] == 0x02 || w[1] == 0x03))
            .expect("KeyUsage extension must contain a BIT STRING");
        assert_eq!(
            window.get(bitstring_pos + 2).copied(),
            Some(0x07),
            "ECDSA leaf cert KeyUsage BIT STRING should have 7 unused bits, got {:02x?}",
            window
        );
        let ku_first_byte = window
            .get(bitstring_pos + 3)
            .copied()
            .expect("KeyUsage BIT STRING missing value byte");
        assert_eq!(
            ku_first_byte, 0x80,
            "ECDSA leaf cert KeyUsage should be digitalSignature (0x80) only, got 0x{:02x} in {:02x?}",
            ku_first_byte, window
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
