use crate::config::RoutingConfig;
use std::collections::{BTreeSet, HashSet};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathMode {
    /// Append original path directly after platform prefix: `<prefix><path>`.
    Direct,
    /// `raw.githubusercontent.com/<owner>/<repo>/<rest>` -> `/gh/<owner>/<repo>/raw/<rest>`.
    GitHubRaw,
    /// `crates.io`: only rewrite `/api/v1/crates...`, stripping `/api/v1/crates` because Xget prepends it.
    CratesApi,
    /// Strip a fixed prefix (case-insensitive) if present before prepending platform prefix.
    StripPrefix(&'static str),
    /// Only rewrite when path starts with required prefix, stripping it.
    RequireAndStripPrefix(&'static str),
    /// Only rewrite when path contains substring (e.g. ghcr.io `/v2/homebrew/`).
    ContainsSubstr(&'static str),
}

#[derive(Debug, Clone)]
pub struct PlatformSpec {
    pub key: String,
    pub host: String,
    /// Leading-slash prefix with no trailing slash, e.g. `/gh`, `/pypi/files`, `/ip/openai`.
    pub prefix: String,
    pub path_mode: PathMode,
    pub category: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteMatch {
    pub platform_key: String,
    pub original_host: String,
    /// Path + optional `?query` appended to an Xget node base URL (always starts with `/`).
    pub xget_path_and_query: String,
    /// Prefix used (e.g. `/gh`), helpful for reversing Location redirects.
    pub xget_prefix: String,
}

/// Complete platform catalog aligned with `xixu-me/xget` (`src/config/platform-catalog.js`,
/// `src/routing/platform-index.js`, and `src/routing/platform-transformers.js`), plus `gh-raw`.
pub fn builtin_catalog() -> Vec<PlatformSpec> {
    let mut specs = Vec::new();
    let mut add = |key: &str, host: &str, path_mode: PathMode, category: &'static str| {
        let prefix = if key == "gh-raw" {
            "/gh".to_string()
        } else {
            format!("/{}", key.replace('-', "/"))
        };
        specs.push(PlatformSpec {
            key: key.to_string(),
            host: host.to_ascii_lowercase(),
            prefix,
            path_mode,
            category,
        });
    };

    // Code Repositories & Version Control
    add("gh-raw", "raw.githubusercontent.com", PathMode::GitHubRaw, "code");
    add("homebrew", "github.com", PathMode::RequireAndStripPrefix("/homebrew"), "pkg");
    add("gh", "github.com", PathMode::Direct, "code");
    add("gist", "gist.github.com", PathMode::Direct, "code");
    add("gl", "gitlab.com", PathMode::Direct, "code");
    add("gitea", "gitea.com", PathMode::Direct, "code");
    add("codeberg", "codeberg.org", PathMode::Direct, "code");
    add("sf", "sourceforge.net", PathMode::Direct, "code");
    add("aosp", "android.googlesource.com", PathMode::Direct, "code");
    add("hf", "huggingface.co", PathMode::Direct, "code");
    add("civitai", "civitai.com", PathMode::Direct, "code");

    // Package Managers
    add("npm", "registry.npmjs.org", PathMode::Direct, "pkg");
    add("pypi", "pypi.org", PathMode::Direct, "pkg");
    add("pypi-files", "files.pythonhosted.org", PathMode::Direct, "pkg");
    add("conda", "repo.anaconda.com", PathMode::Direct, "pkg");
    add("conda-community", "conda.anaconda.org", PathMode::Direct, "pkg");
    add("maven", "repo1.maven.org", PathMode::Direct, "pkg");
    add("apache", "downloads.apache.org", PathMode::Direct, "pkg");
    add("gradle", "plugins.gradle.org", PathMode::Direct, "pkg");
    add("homebrew-api", "formulae.brew.sh", PathMode::StripPrefix("/api"), "pkg");
    add("homebrew-bottles", "ghcr.io", PathMode::ContainsSubstr("/v2/homebrew/"), "pkg");
    add("rubygems", "rubygems.org", PathMode::Direct, "pkg");
    add("cran", "cran.r-project.org", PathMode::Direct, "pkg");
    add("cpan", "www.cpan.org", PathMode::Direct, "pkg");
    add("ctan", "tug.ctan.org", PathMode::Direct, "pkg");
    add("golang", "proxy.golang.org", PathMode::Direct, "pkg");
    add("nuget", "api.nuget.org", PathMode::Direct, "pkg");
    add("crates", "crates.io", PathMode::CratesApi, "pkg");
    add("packagist", "repo.packagist.org", PathMode::Direct, "pkg");
    add("flathub", "dl.flathub.org", PathMode::Direct, "pkg");

    // Linux Distributions
    add("debian", "deb.debian.org", PathMode::Direct, "linux");
    add("ubuntu", "archive.ubuntu.com", PathMode::Direct, "linux");
    add("fedora", "mirrors.kernel.org", PathMode::RequireAndStripPrefix("/fedora"), "linux");
    add("rocky", "download.rockylinux.org", PathMode::Direct, "linux");
    add("opensuse", "download.opensuse.org", PathMode::Direct, "linux");
    add("arch", "geo.mirror.pkgbuild.com", PathMode::Direct, "linux");

    // Other Resources
    add("arxiv", "arxiv.org", PathMode::Direct, "other");
    add("fdroid", "f-droid.org", PathMode::Direct, "other");
    add("jenkins", "updates.jenkins.io", PathMode::Direct, "other");

    // AI Inference Providers
    add("ip-openai", "api.openai.com", PathMode::Direct, "ai");
    add("ip-anthropic", "api.anthropic.com", PathMode::Direct, "ai");
    add("ip-gemini", "generativelanguage.googleapis.com", PathMode::Direct, "ai");
    add("ip-vertexai", "aiplatform.googleapis.com", PathMode::Direct, "ai");
    add("ip-cohere", "api.cohere.ai", PathMode::Direct, "ai");
    add("ip-mistralai", "api.mistral.ai", PathMode::Direct, "ai");
    add("ip-xai", "api.x.ai", PathMode::Direct, "ai");
    add("ip-githubmodels", "models.github.ai", PathMode::Direct, "ai");
    add("ip-nvidiaapi", "integrate.api.nvidia.com", PathMode::Direct, "ai");
    add("ip-perplexity", "api.perplexity.ai", PathMode::Direct, "ai");
    add("ip-braintrust", "api.braintrust.dev", PathMode::Direct, "ai");
    add("ip-groq", "api.groq.com", PathMode::Direct, "ai");
    add("ip-cerebras", "api.cerebras.ai", PathMode::Direct, "ai");
    add("ip-sambanova", "api.sambanova.ai", PathMode::Direct, "ai");
    add("ip-siray", "api.siray.ai", PathMode::Direct, "ai");
    add("ip-huggingface", "router.huggingface.co", PathMode::Direct, "ai");
    add("ip-together", "api.together.xyz", PathMode::Direct, "ai");
    add("ip-replicate", "api.replicate.com", PathMode::Direct, "ai");
    add("ip-fireworks", "api.fireworks.ai", PathMode::Direct, "ai");
    add("ip-nebius", "api.studio.nebius.ai", PathMode::Direct, "ai");
    add("ip-jina", "api.jina.ai", PathMode::Direct, "ai");
    add("ip-voyageai", "api.voyageai.com", PathMode::Direct, "ai");
    add("ip-falai", "fal.run", PathMode::Direct, "ai");
    add("ip-novita", "api.novita.ai", PathMode::Direct, "ai");
    add("ip-burncloud", "ai.burncloud.com", PathMode::Direct, "ai");
    add("ip-openrouter", "openrouter.ai", PathMode::Direct, "ai");
    add("ip-poe", "api.poe.com", PathMode::Direct, "ai");
    add("ip-featherlessai", "api.featherless.ai", PathMode::Direct, "ai");
    add("ip-hyperbolic", "api.hyperbolic.xyz", PathMode::Direct, "ai");

    // Container Registries
    add("cr-docker", "registry-1.docker.io", PathMode::Direct, "container");
    add("cr-quay", "quay.io", PathMode::Direct, "container");
    add("cr-gcr", "gcr.io", PathMode::Direct, "container");
    add("cr-mcr", "mcr.microsoft.com", PathMode::Direct, "container");
    add("cr-ecr", "public.ecr.aws", PathMode::Direct, "container");
    add("cr-ghcr", "ghcr.io", PathMode::Direct, "container");
    add("cr-gitlab", "registry.gitlab.com", PathMode::Direct, "container");
    add("cr-redhat", "registry.redhat.io", PathMode::Direct, "container");
    add("cr-oracle", "container-registry.oracle.com", PathMode::Direct, "container");
    add("cr-cloudsmith", "docker.cloudsmith.io", PathMode::Direct, "container");
    add("cr-digitalocean", "registry.digitalocean.com", PathMode::Direct, "container");
    add("cr-vmware", "projects.registry.vmware.com", PathMode::Direct, "container");
    add("cr-k8s", "registry.k8s.io", PathMode::Direct, "container");
    add("cr-heroku", "registry.heroku.com", PathMode::Direct, "container");
    add("cr-suse", "registry.suse.com", PathMode::Direct, "container");
    add("cr-opensuse", "registry.opensuse.org", PathMode::Direct, "container");
    add("cr-gitpod", "registry.gitpod.io", PathMode::Direct, "container");

    specs
}

#[derive(Debug, Clone)]
pub struct Router {
    active_specs: Vec<PlatformSpec>,
    active_hosts: BTreeSet<String>,
    /// Hostnames of configured Xget nodes — strictly excluded from interception to avoid loops.
    excluded_node_hosts: HashSet<String>,
}

impl Router {
    pub fn from_config(cfg: &RoutingConfig, xget_nodes: &[String]) -> Self {
        let excluded_node_hosts: HashSet<String> = xget_nodes
            .iter()
            .filter_map(|u| Url::parse(u).ok())
            .filter_map(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .collect();

        let enable_all = cfg
            .enabled_platforms
            .iter()
            .any(|k| k.eq_ignore_ascii_case("all") || k == "*");
        let enabled_set: HashSet<String> = cfg
            .enabled_platforms
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let disabled_set: HashSet<String> = cfg
            .disabled_platforms
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        let mut active_specs = Vec::new();
        for spec in builtin_catalog() {
            if excluded_node_hosts.contains(&spec.host) {
                continue;
            }
            if disabled_set.contains(&spec.key) {
                continue;
            }
            if enable_all || enabled_set.contains(&spec.key) {
                active_specs.push(spec);
            }
        }

        for custom in &cfg.custom_rules {
            let host = custom.host.trim().to_ascii_lowercase();
            if host.is_empty() || excluded_node_hosts.contains(&host) {
                continue;
            }
            let prefix = if custom.prefix.starts_with('/') {
                custom.prefix.trim_end_matches('/').to_string()
            } else {
                format!("/{}", custom.prefix.trim_end_matches('/'))
            };
            active_specs.push(PlatformSpec {
                key: format!("custom:{}", host),
                host,
                prefix,
                path_mode: PathMode::Direct,
                category: "custom",
            });
        }

        let active_hosts: BTreeSet<String> = active_specs.iter().map(|s| s.host.clone()).collect();

        Self {
            active_specs,
            active_hosts,
            excluded_node_hosts,
        }
    }

    pub fn active_hosts(&self) -> Vec<String> {
        self.active_hosts.iter().cloned().collect()
    }

    pub fn active_specs(&self) -> &[PlatformSpec] {
        &self.active_specs
    }

    /// Normalize a host string (strip port and brackets, lowercase).
    pub fn normalize_host(raw: &str) -> String {
        let trimmed = raw.trim();
        let without_port = if trimmed.starts_with('[') {
            trimmed
                .split(']')
                .next()
                .unwrap_or(trimmed)
                .trim_start_matches('[')
        } else {
            trimmed.split(':').next().unwrap_or(trimmed)
        };
        without_port.trim_end_matches('.').to_ascii_lowercase()
    }

    /// Returns true if this host should be MITM'd / intercepted for Xget rewriting.
    pub fn matches_host(&self, raw_host: &str) -> bool {
        let host = Self::normalize_host(raw_host);
        if self.excluded_node_hosts.contains(&host) {
            return false;
        }
        self.active_hosts.contains(&host)
    }

    /// Rewrite `(host, path_and_query)` into an Xget path if matched by an active platform.
    pub fn rewrite(&self, raw_host: &str, path_and_query: &str) -> Option<RewriteMatch> {
        let host = Self::normalize_host(raw_host);
        if self.excluded_node_hosts.contains(&host) {
            return None;
        }

        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let norm_path = if path.is_empty() { "/" } else { path };

        for spec in &self.active_specs {
            if spec.host != host {
                continue;
            }
            if let Some(rewritten_path) = apply_path_mode(spec, norm_path) {
                let full = match query {
                    Some(q) if !q.is_empty() => format!("{}?{}", rewritten_path, q),
                    _ => rewritten_path,
                };
                return Some(RewriteMatch {
                    platform_key: spec.key.clone(),
                    original_host: host,
                    xget_path_and_query: full,
                    xget_prefix: spec.prefix.clone(),
                });
            }
        }
        None
    }

    /// Convenience helper for CLI testing: rewrite a full URL string against an Xget base node.
    pub fn rewrite_url(&self, raw_url: &str, node_base: &str) -> Option<(RewriteMatch, String)> {
        let parsed = Url::parse(raw_url).ok()?;
        let host = parsed.host_str()?;
        let mut pq = parsed.path().to_string();
        if let Some(q) = parsed.query() {
            pq.push('?');
            pq.push_str(q);
        }
        let m = self.rewrite(host, &pq)?;
        let base = node_base.trim_end_matches('/');
        let target = format!("{}{}", base, m.xget_path_and_query);
        Some((m, target))
    }

    /// Generate a PAC (Proxy Auto-Config) script routing only active Xget hosts through `proxy_addr`.
    pub fn generate_pac(&self, proxy_addr: &str, passthrough_proxy: Option<&str>) -> String {
        let fallback = match passthrough_proxy {
            Some(p) => {
                let hp = p
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .trim_end_matches('/');
                format!("PROXY {}; DIRECT", hp)
            }
            None => "DIRECT".to_string(),
        };

        let hosts_js: Vec<String> = self
            .active_hosts
            .iter()
            .map(|h| format!("    {:?}: true", h))
            .collect();

        format!(
            "function FindProxyForURL(url, host) {{\n  var h = host.toLowerCase().replace(/\\.$/, \"\");\n  if (h === \"localhost\" || h === \"::1\" || h === \"[::1]\" || /^127\\.(?:[0-9]{{1,3}}\\.){{2}}[0-9]{{1,3}}$/.test(h)) {{\n    return \"DIRECT\";\n  }}\n  var xgetHosts = {{\n{}\n  }};\n  if (xgetHosts[h]) {{\n    return \"PROXY {}\";\n  }}\n  return \"{}\";\n}}\n",
            hosts_js.join(",\n"),
            proxy_addr,
            fallback
        )
    }
}

fn apply_path_mode(spec: &PlatformSpec, path: &str) -> Option<String> {
    match spec.path_mode {
        PathMode::Direct => {
            let p = if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{}", path)
            };
            Some(format!("{}{}", spec.prefix, p))
        }
        PathMode::GitHubRaw => {
            // /<owner>/<repo>/<ref_and_file...> -> /gh/<owner>/<repo>/raw/<ref_and_file...>
            let trimmed = path.trim_start_matches('/');
            let mut parts = trimmed.splitn(3, '/');
            let owner = parts.next()?;
            let repo = parts.next()?;
            let rest = parts.next()?;
            if owner.is_empty() || repo.is_empty() || rest.is_empty() {
                return None;
            }
            Some(format!("{}/{}/{}/raw/{}", spec.prefix, owner, repo, rest))
        }
        PathMode::CratesApi => {
            // Xget prepends /api/v1/crates, so strip it to prevent double-prefixing.
            if let Some(rest) = path.strip_prefix("/api/v1/crates") {
                if rest.is_empty() || rest.starts_with('/') {
                    let suffix = if rest.is_empty() { "/" } else { rest };
                    return Some(format!("{}{}", spec.prefix, suffix));
                }
            }
            None
        }
        PathMode::StripPrefix(p) => {
            let lower = path.to_ascii_lowercase();
            let rest = if lower.starts_with(p) {
                &path[p.len()..]
            } else {
                path
            };
            let suffix = if rest.is_empty() {
                "/".to_string()
            } else if rest.starts_with('/') {
                rest.to_string()
            } else {
                format!("/{}", rest)
            };
            Some(format!("{}{}", spec.prefix, suffix))
        }
        PathMode::RequireAndStripPrefix(p) => {
            let lower = path.to_ascii_lowercase();
            if lower.starts_with(p) {
                let rest = &path[p.len()..];
                if rest.is_empty() || rest.starts_with('/') {
                    let suffix = if rest.is_empty() { "/" } else { rest };
                    return Some(format!("{}{}", spec.prefix, suffix));
                }
            }
            None
        }
        PathMode::ContainsSubstr(needle) => {
            if path.contains(needle) {
                let p = if path.starts_with('/') {
                    path.to_string()
                } else {
                    format!("/{}", path)
                };
                Some(format!("{}{}", spec.prefix, p))
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RoutingConfig;

    #[test]
    fn rewrites_github_git_and_raw() {
        let router = Router::from_config(&RoutingConfig::default(), &["https://xget.xi-xu.me".into()]);

        let (m, url) = router
            .rewrite_url(
                "https://github.com/xixu-me/xget.git/info/refs?service=git-upload-pack",
                "https://xget.xi-xu.me",
            )
            .unwrap();
        assert_eq!(m.platform_key, "gh");
        assert_eq!(
            url,
            "https://xget.xi-xu.me/gh/xixu-me/xget.git/info/refs?service=git-upload-pack"
        );

        let (m, url) = router
            .rewrite_url(
                "https://raw.githubusercontent.com/xixu-me/xget/main/package.json",
                "https://xget.xi-xu.me",
            )
            .unwrap();
        assert_eq!(m.platform_key, "gh-raw");
        assert_eq!(
            url,
            "https://xget.xi-xu.me/gh/xixu-me/xget/raw/main/package.json"
        );

        let (m, url) = router
            .rewrite_url(
                "https://raw.githubusercontent.com/xixu-me/xget/refs/heads/main/README.md",
                "https://xget.xi-xu.me",
            )
            .unwrap();
        assert_eq!(m.platform_key, "gh-raw");
        assert_eq!(
            url,
            "https://xget.xi-xu.me/gh/xixu-me/xget/raw/refs/heads/main/README.md"
        );
    }

    #[test]
    fn rewrites_crates_and_skips_non_api() {
        let router = Router::from_config(&RoutingConfig::default(), &["https://xget.xi-xu.me".into()]);
        let (_, url) = router
            .rewrite_url(
                "https://crates.io/api/v1/crates/serde/1.0.0/download",
                "https://xget.xi-xu.me",
            )
            .unwrap();
        assert_eq!(url, "https://xget.xi-xu.me/crates/serde/1.0.0/download");

        // Non-API web page on crates.io should not be mis-rewritten
        assert!(router.rewrite("crates.io", "/crates/serde").is_none());
    }

    #[test]
    fn never_intercepts_xget_node_itself() {
        let mut cfg = RoutingConfig::default();
        cfg.custom_rules.push(crate::config::CustomRule {
            host: "xget.xi-xu.me".into(),
            prefix: "/loop".into(),
        });
        let router = Router::from_config(&cfg, &["https://xget.xi-xu.me".into()]);
        assert!(!router.matches_host("xget.xi-xu.me"));
    }

    #[test]
    fn pac_routes_loopback_direct_even_with_passthrough_proxy() {
        let router = Router::from_config(&RoutingConfig::default(), &["https://xget.xi-xu.me".into()]);
        let pac = router.generate_pac("127.0.0.1:17890", Some("http://127.0.0.1:7897"));
        let direct_pos = pac
            .find("/^127\\.(?:[0-9]{1,3}\\.){2}[0-9]{1,3}$/.test(h)")
            .expect("strict IPv4 loopback bypass missing");
        let fallback_pos = pac.find("PROXY 127.0.0.1:7897; DIRECT").expect("fallback missing");
        assert!(direct_pos < fallback_pos);
        assert!(
            !pac.contains("indexOf(\"127.\")"),
            "PAC must not use prefix matching that false-positives on domains like 127.0.0.1.nip.io"
        );
    }
}
