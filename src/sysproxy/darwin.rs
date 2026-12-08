use super::PacSetting;
use anyhow::{ensure, Context, Result};

fn services(output: &str) -> Result<Vec<(&str, bool)>> {
    let mut lines = output.lines();
    ensure!(lines.next().is_some_and(|line| line.starts_with("An asterisk (*)")), "Unrecognized network service list");
    let mut result = Vec::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, enabled) = line.strip_prefix('*').map_or((line, true), |name| (name, false));
        ensure!(!name.trim().is_empty() && !result.iter().any(|(existing, _)| *existing == name), "Invalid or ambiguous network service name");
        result.push((name, enabled));
    }
    Ok(result)
}

fn pac(output: &str) -> Result<PacSetting> {
    let url = output.lines().find_map(|line| line.strip_prefix("URL:")).context("Missing networksetup PAC URL")?.trim();
    let enabled = match output.lines().find_map(|line| line.strip_prefix("Enabled:")).map(str::trim) {
        Some("Yes") => true,
        Some("No") => false,
        _ => anyhow::bail!("Unrecognized networksetup PAC state"),
    };
    Ok(PacSetting { url: (!matches!(url, "" | "(null)")).then(|| url.to_owned()), enabled, manual: false })
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{pac, services};
    use crate::macos::{change_pac, read_tool, PacOperation};
    use crate::sysproxy::{PacSnapshot, PacStore, PacSetting, SysProxyState};
    use anyhow::{ensure, Result};

    pub(super) const NETWORKSETUP: &str = "/usr/sbin/networksetup";

    pub(crate) struct MacPacStore;

    fn location() -> Result<String> {
        let value = read_tool(NETWORKSETUP, &["-getcurrentlocation"])?;
        let value = value.trim_end_matches('\n');
        ensure!(!value.is_empty(), "No macOS network location");
        Ok(value.to_owned())
    }

    fn read_pac(service: &str) -> Result<(String, PacSetting)> {
        let raw = read_tool(NETWORKSETUP, &["-getautoproxyurl", service])?;
        let setting = pac(&raw)?;
        Ok((raw, setting))
    }

    impl PacStore for MacPacStore {
        fn summary(&self) -> Result<SysProxyState> {
            let raw = read_tool("/usr/sbin/scutil", &["--proxy"])?;
            let lookup = |key: &str| raw.lines().filter_map(|line| line.trim().split_once(" : "))
                .find_map(|(k, v)| (k == key).then_some(v));
            let pac_url = (lookup("ProxyAutoConfigEnable") == Some("1"))
                .then(|| lookup("ProxyAutoConfigURLString").map(str::to_owned)).flatten();
            let manual = ["HTTPS", "HTTP"].into_iter().find(|key| lookup(&format!("{key}Enable")) == Some("1"));
            let manual_server = manual.and_then(|key| {
                let host = lookup(&format!("{key}Proxy"))?;
                Some(match lookup(&format!("{key}Port")) {
                    Some(port) => format!("{host}:{port}"),
                    None => host.to_owned(),
                })
            });
            Ok(SysProxyState { pac_url, manual_enabled: manual.is_some(), manual_server })
        }

        fn snapshot(&self) -> Result<PacSnapshot> {
            let mut result = PacSnapshot { scope: location()?, ..Default::default() };
            let raw = read_tool(NETWORKSETUP, &["-listallnetworkservices"])?;
            for (service, enabled) in services(&raw)? {
                result.settings.insert(service.to_owned(), read_pac(service)?.1);
                if enabled { result.eligible.insert(service.to_owned()); }
            }
            ensure!(result.scope == location()?, "Network location changed while reading PAC");
            Ok(result)
        }

        fn intermediate(&self, from: &PacSetting, to: &PacSetting) -> Option<PacSetting> {
            (from.url != to.url && !to.enabled).then(|| PacSetting { url: to.url.clone(), enabled: true, manual: false })
        }

        fn write(&self, scope: &str, service: &str, from: &PacSetting, to: &PacSetting) -> Result<()> {
            let (mut raw, mut current) = read_pac(service)?;
            ensure!(&current == from && location()? == scope, "PAC changed before it could be updated");
            if current.url != to.url {
                change_pac(scope, service, &raw, PacOperation::Url(to.url.as_deref().unwrap_or("")))?;
                (raw, current) = read_pac(service)?;
                ensure!(current.url == to.url, "PAC URL was not set or was changed externally");
            }
            if current.enabled != to.enabled {
                change_pac(scope, service, &raw, PacOperation::Enabled(to.enabled))?;
            }
            ensure!(location()? == scope && &read_pac(service)?.1 == to, "PAC update could not be verified");
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) use platform::MacPacStore;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_names_preserve_spaces_and_skip_disabled_services_for_enable() {
        let text = "An asterisk (*) denotes that a network service is disabled.\nOffice Wi-Fi\n*USB LAN\n";
        assert_eq!(services(text).unwrap(), vec![("Office Wi-Fi", true), ("USB LAN", false)]);
        assert!(services("unexpected reply").is_err());
    }

    #[test]
    fn disabled_pac_still_has_its_configured_url() {
        assert_eq!(pac("URL: https://old.invalid/proxy.pac\nEnabled: No\n").unwrap(),
            PacSetting { url: Some("https://old.invalid/proxy.pac".into()), enabled: false, manual: false });
        assert_eq!(pac("URL: (null)\nEnabled: No\n").unwrap(), PacSetting::default());
        assert!(pac("URL: proxy.pac\nEnabled: ?").is_err());
    }
}
