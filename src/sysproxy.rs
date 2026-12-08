use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

#[cfg(any(target_os = "macos", test))]
mod darwin;
#[cfg(target_os = "linux")]
mod linux;

#[derive(Debug, Clone, Default, Serialize)]
pub struct SysProxyState {
    pub pac_url: Option<String>,
    pub manual_enabled: bool,
    pub manual_server: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PacSetting {
    url: Option<String>,
    enabled: bool,
    manual: bool,
}

#[derive(Clone, Default)]
struct PacSnapshot {
    scope: String,
    settings: BTreeMap<String, PacSetting>,
    eligible: BTreeSet<String>,
}

trait PacStore: Send + Sync {
    fn summary(&self) -> Result<SysProxyState>;
    fn snapshot(&self) -> Result<PacSnapshot>;
    fn write(&self, scope: &str, key: &str, from: &PacSetting, to: &PacSetting) -> Result<()>;
    fn keep_external_change_pending(&self) -> bool { false }
    fn intermediate(&self, _from: &PacSetting, _to: &PacSetting) -> Option<PacSetting> { None }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
struct SinglePacStore;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl PacStore for SinglePacStore {
    fn summary(&self) -> Result<SysProxyState> { read_windows_inet_settings() }

    fn snapshot(&self) -> Result<PacSnapshot> {
        let url = self.summary()?.pac_url;
        Ok(PacSnapshot {
            settings: [(String::new(), PacSetting { enabled: url.is_some(), url, manual: false })].into(),
            eligible: [String::new()].into(),
            ..Default::default()
        })
    }

    fn write(&self, _: &str, _: &str, from: &PacSetting, to: &PacSetting) -> Result<()> {
        anyhow::ensure!(self.summary()?.pac_url == from.url, "System PAC changed externally");
        set_windows_pac_url(to.url.as_deref())?;
        anyhow::ensure!(self.summary()?.pac_url == to.url, "System PAC change could not be verified");
        Ok(())
    }
}

pub struct SysProxyManager {
    store: Box<dyn PacStore>,
    inner: Mutex<ManagedPac>,
}

impl Default for SysProxyManager {
    fn default() -> Self {
        #[cfg(target_os = "macos")]
        let store = Box::new(darwin::MacPacStore);
        #[cfg(target_os = "linux")]
        let store = Box::new(linux::GnomePacStore);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let store = Box::new(SinglePacStore);
        Self { store, inner: Mutex::default() }
    }
}

struct OwnedSetting {
    previous: PacSetting,
    target: PacSetting,
    written: Vec<PacSetting>,
}

#[derive(Default)]
struct ManagedPac {
    scope: String,
    services: BTreeMap<String, OwnedSetting>,
}

#[derive(Clone)]
pub(crate) struct PacResume(PacSnapshot);

impl SysProxyManager {
    pub fn read_system_state(&self) -> SysProxyState {
        self.store.summary().unwrap_or_default()
    }

    pub fn is_managed_active(&self) -> bool {
        self.managed_status(&self.read_system_state()).0
    }

    pub(crate) fn managed_status(&self, system: &SysProxyState) -> (bool, bool) {
        // An authorization dialog can be open while the GUI refreshes its state.
        let Ok(state) = self.inner.try_lock() else { return (false, true) };
        let active = system.pac_url.is_some() && state.services.values().any(|owned| owned.target.url == system.pac_url);
        (active, !state.services.is_empty())
    }

    pub fn enable_pac(&self, pac_url: &str) -> Result<()> {
        self.enable(pac_url, None)
    }

    fn enable(&self, url: &str, resume: Option<&PacResume>) -> Result<()> {
        let mut state = self.inner.lock().unwrap();
        let current = self.store.snapshot()?;
        if !state.services.is_empty() {
            anyhow::ensure!(current.scope == state.scope,
                "Restore the previous network location before retrying PAC cleanup");
            if self.store.keep_external_change_pending() {
                anyhow::ensure!(state.services.iter().all(|(key, owned)| current.settings.get(key)
                    .is_some_and(|setting| setting == &owned.previous || owned.written.contains(setting))),
                    "System PAC changed externally; restore those settings before retrying cleanup");
            }
            state.services.retain(|key, owned| current.settings.get(key)
                .is_some_and(|setting| setting != &owned.previous && owned.written.contains(setting)));
        }
        let keys = if let Some(PacResume(previous)) = resume {
            anyhow::ensure!(current.scope == previous.scope, "Network location changed; PAC was not re-enabled");
            anyhow::ensure!(previous.settings.iter().all(|(key, value)| current.settings.get(key) == Some(value) && current.eligible.contains(key)),
                "System PAC changed externally; it was not re-enabled");
            previous.settings.keys().cloned().collect()
        } else {
            current.eligible.clone()
        };
        anyhow::ensure!(!keys.is_empty(), "No enabled network services for system PAC");
        let target = PacSetting { url: Some(url.to_owned()), enabled: true, manual: false };
        for key in &keys {
            match state.services.get(key) {
                Some(owned) => anyhow::ensure!(owned.target == target && current.settings.get(key) == Some(&target),
                    "Finish cleaning up the existing PAC before changing it"),
                None => anyhow::ensure!(current.settings.get(key) != Some(&target),
                    "System PAC already points to this proxy and was not taken over"),
            }
        }
        state.scope = current.scope;
        let mut attempted = ManagedPac { scope: state.scope.clone(), ..Default::default() };
        for key in keys {
            if state.services.contains_key(&key) { continue; }
            let previous = current.settings[&key].clone();
            let mut written = vec![target.clone()];
            written.extend(self.store.intermediate(&previous, &target));
            attempted.services.insert(key.clone(), OwnedSetting { previous: previous.clone(), target: target.clone(), written });
            if let Err(error) = self.store.write(&state.scope, &key, &previous, &target) {
                let rollback = self.restore(&mut attempted);
                state.services.append(&mut attempted.services);
                return match rollback {
                    Ok(_) => Err(error.context(format!("Could not set PAC for {key:?}"))),
                    Err(rollback) => Err(anyhow!("Could not set PAC for {key:?}: {error:#}; rollback incomplete: {rollback:#}")),
                };
            }
        }
        state.services.append(&mut attempted.services);
        Ok(())
    }

    pub(crate) fn resume_pac(&self, url: &str, previous: &PacResume) -> Result<()> {
        self.enable(url, Some(previous))
    }

    pub fn disable_pac(&self) -> Result<()> {
        self.release_pac().map(|_| ())
    }

    pub(crate) fn release_pac(&self) -> Result<Option<PacResume>> {
        self.restore(&mut self.inner.lock().unwrap())
    }

    fn restore(&self, state: &mut ManagedPac) -> Result<Option<PacResume>> {
        if state.services.is_empty() { return Ok(None); }
        let current = self.store.snapshot()?;
        anyhow::ensure!(current.scope == state.scope, "Restore the previous network location before retrying PAC cleanup");
        let mut restored = PacSnapshot { scope: state.scope.clone(), ..Default::default() };
        let mut errors = Vec::new();
        state.services.retain(|key, owned| {
            let Some(setting) = current.settings.get(key) else {
                // The service was deleted, and cannot use the PAC anymore.
                return false;
            };
            if setting == &owned.previous {
                return false;
            }
            if !owned.written.contains(setting) {
                if self.store.keep_external_change_pending() {
                    errors.push(format!("{key:?}: System PAC changed externally; no settings were overwritten"));
                    return true;
                }
                return false;
            }
            let intermediate = self.store.intermediate(setting, &owned.previous);
            match self.store.write(&state.scope, key, setting, &owned.previous) {
                Ok(()) => {
                    restored.settings.insert(key.clone(), owned.previous.clone());
                    false
                }
                Err(error) => {
                    if let Some(step) = intermediate {
                        if !owned.written.contains(&step) { owned.written.push(step); }
                    }
                    errors.push(format!("{key:?}: {error:#}"));
                    true
                }
            }
        });
        anyhow::ensure!(errors.is_empty(), "PAC restoration failed: {}", errors.join("; "));
        Ok((!restored.settings.is_empty()).then_some(PacResume(restored)))
    }
}

#[cfg(test)]
mod pac_tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Default)]
    struct SnapshotStore {
        data: Mutex<PacSnapshot>,
        failures: Mutex<BTreeSet<String>>,
        fail_restore: Mutex<bool>,
    }

    impl SnapshotStore {
        fn new(snapshot: PacSnapshot) -> Self {
            Self { data: Mutex::new(snapshot), ..Default::default() }
        }
    }

    impl PacStore for Arc<SnapshotStore> {
        fn summary(&self) -> Result<SysProxyState> {
            let data = self.data.lock().unwrap();
            let pac_url = data.settings.get("Ethernet").filter(|setting| setting.enabled)
                .and_then(|setting| setting.url.clone());
            Ok(SysProxyState { pac_url, ..Default::default() })
        }
        fn snapshot(&self) -> Result<PacSnapshot> { Ok(self.data.lock().unwrap().clone()) }

        fn write(&self, scope: &str, key: &str, from: &PacSetting, to: &PacSetting) -> Result<()> {
            let mut data = self.data.lock().unwrap();
            anyhow::ensure!(scope == data.scope && data.settings.get(key) == Some(from), "simulated stale write");
            anyhow::ensure!(!self.failures.lock().unwrap().contains(key) &&
                !(*self.fail_restore.lock().unwrap() && from.url.as_deref() == Some(OURS)),
                "simulated write failure");
            data.settings.insert(key.to_owned(), to.clone());
            Ok(())
        }
    }

    fn setting(url: &str, enabled: bool) -> PacSetting {
        PacSetting { url: Some(url.to_owned()), enabled, manual: false }
    }

    const OURS: &str = "http://127.0.0.1:17890/proxy.pac";

    fn manager() -> (SysProxyManager, Arc<SnapshotStore>) {
        let snapshot = PacSnapshot {
            scope: "Automatic".into(),
            settings: [
                ("Ethernet".into(), setting("https://old.invalid/work", true)),
                ("Wi-Fi".into(), setting("https://old.invalid/wifi", false)),
                ("Disabled".into(), PacSetting::default()),
            ].into(),
            eligible: ["Ethernet".into(), "Wi-Fi".into()].into(),
        };
        let store = Arc::new(SnapshotStore::new(snapshot));
        (SysProxyManager { store: Box::new(store.clone()), inner: Mutex::default() }, store)
    }

    #[test]
    fn pac_snapshot_distinguishes_disabled_url_and_multiple_services() {
        let (manager, store) = manager();
        let original = store.snapshot().unwrap();
        manager.enable_pac(OURS).unwrap();
        let active = store.snapshot().unwrap();
        assert_eq!(active.settings["Wi-Fi"], setting(OURS, true));
        assert_eq!(active.settings["Ethernet"], setting(OURS, true));
        assert_eq!(active.settings["Disabled"], PacSetting::default());
        manager.disable_pac().unwrap();
        assert_eq!(store.snapshot().unwrap().settings, original.settings);
    }

    #[test]
    fn partial_enable_rolls_back_earlier_services() {
        let (manager, store) = manager();
        let original = store.snapshot().unwrap();
        store.failures.lock().unwrap().insert("Wi-Fi".into());
        assert!(manager.enable_pac(OURS).is_err());
        assert!(!manager.is_managed_active());
        assert_eq!(store.snapshot().unwrap().settings, original.settings);
    }

    #[test]
    fn failed_rollback_of_partial_enable_retains_ownership() {
        let (manager, store) = manager();
        let baseline = store.snapshot().unwrap();
        store.failures.lock().unwrap().insert("Wi-Fi".into());
        *store.fail_restore.lock().unwrap() = true;
        let error = manager.enable_pac(OURS).unwrap_err();
        assert!(error.to_string().contains("rollback incomplete"));
        assert!(manager.is_managed_active());
        assert_eq!(store.snapshot().unwrap().settings["Ethernet"], setting(OURS, true));
        *store.fail_restore.lock().unwrap() = false;
        manager.disable_pac().unwrap();
        assert_eq!(store.snapshot().unwrap().settings, baseline.settings);
    }

    #[test]
    fn no_eligible_service_leaves_settings_alone() {
        let (manager, store) = manager();
        store.data.lock().unwrap().eligible.clear();
        let baseline = store.snapshot().unwrap();
        assert!(manager.enable_pac(OURS).is_err());
        assert_eq!(store.snapshot().unwrap().settings, baseline.settings);
    }

    #[test]
    fn restore_preserves_external_changes_and_can_retry_failed_write() {
        let (manager, store) = manager();
        manager.enable_pac(OURS).unwrap();
        let external = setting("https://external.invalid/pac", true);
        store.data.lock().unwrap().settings.insert("Wi-Fi".into(), external.clone());
        store.failures.lock().unwrap().insert("Ethernet".into());
        assert!(manager.disable_pac().is_err());
        assert!(manager.is_managed_active());
        store.failures.lock().unwrap().clear();
        let previous = manager.release_pac().unwrap().unwrap();
        manager.resume_pac(OURS, &previous).unwrap();
        assert_eq!(store.snapshot().unwrap().settings["Wi-Fi"], external);
        assert_eq!(store.snapshot().unwrap().settings["Ethernet"], setting(OURS, true));
    }

    #[test]
    fn external_pac_is_not_reported_as_active_and_can_be_taken_over_again() {
        let (manager, store) = manager();
        let baseline = store.snapshot().unwrap();
        manager.enable_pac(OURS).unwrap();
        assert!(manager.is_managed_active());
        let external = setting("https://external.invalid/pac", true);
        store.data.lock().unwrap().settings.insert("Ethernet".into(), external.clone());
        assert_eq!(manager.managed_status(&manager.read_system_state()), (false, true));
        manager.enable_pac(OURS).unwrap();
        assert!(manager.is_managed_active());
        manager.disable_pac().unwrap();
        let settings = store.snapshot().unwrap().settings;
        assert_eq!(settings["Ethernet"], external);
        assert_eq!(settings["Wi-Fi"], baseline.settings["Wi-Fi"]);
    }

    #[test]
    fn release_in_another_location_keeps_ownership_for_retry() {
        let (manager, store) = manager();
        manager.enable_pac(OURS).unwrap();
        store.data.lock().unwrap().scope = "Travel".into();
        assert!(manager.disable_pac().is_err());
        assert!(manager.is_managed_active());
        store.data.lock().unwrap().scope = "Automatic".into();
        manager.disable_pac().unwrap();
        assert!(!manager.is_managed_active());
    }
}

/// Copy UTF-8 text to the OS clipboard without spawning any console window.
pub fn copy_to_clipboard(text: &str) -> Result<()> {
    #[cfg(windows)]
    {
        win::copy_to_clipboard(text)
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new("/usr/bin/pbcopy").stdin(Stdio::piped()).spawn()?;
        let write = child.stdin.take().unwrap().write_all(text.as_bytes());
        let status = child.wait()?;
        write?;
        anyhow::ensure!(status.success(), "pbcopy failed: {status}");
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::copy_to_clipboard(text)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = text;
        Err(anyhow!("clipboard helper is unavailable on this OS"))
    }
}

/// Open a file or directory using the OS default shell handler.
pub fn open_in_shell(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let absolute = std::path::absolute(path)?;
        let program = if absolute.is_dir() { "explorer.exe" } else { "notepad.exe" };
        std::process::Command::new(program).arg(&absolute).spawn()
            .map_err(|e| anyhow!("failed to open {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open").arg(std::path::absolute(path)?).spawn()?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::open_in_shell(path)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        Err(anyhow!("open_in_shell is unavailable on this OS"))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_windows_inet_settings() -> Result<SysProxyState> {
    #[cfg(windows)]
    {
        win::read_inet_settings()
    }
    #[cfg(not(windows))]
    {
        Ok(SysProxyState::default())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn set_windows_pac_url(url: Option<&str>) -> Result<()> {
    #[cfg(windows)]
    {
        win::set_pac_url(url)
    }
    #[cfg(not(windows))]
    {
        let _ = url;
        Err(anyhow!("Windows system proxy is only available on Windows"))
    }
}

#[cfg(windows)]
mod win {
    use super::SysProxyState;
    use anyhow::{anyhow, Result};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, GlobalFree, HWND};
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
    };

    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, WS_POPUP};

    const INET_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const CF_UNICODETEXT: u32 = 13;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn open_inet_key(access: u32) -> Result<RegKeyGuard> {
        let subkey = to_wide(INET_SUBKEY);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                access,
                &mut hkey,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(anyhow!("RegOpenKeyExW failed with code {}", rc));
        }
        Ok(RegKeyGuard(hkey))
    }

    fn query_string(hkey: HKEY, name: &str) -> Result<Option<String>> {
        let wname = to_wide(name);
        let mut val_type: u32 = 0;
        let mut byte_len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                ptr::null_mut(),
                &mut val_type,
                ptr::null_mut(),
                &mut byte_len,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        anyhow::ensure!(rc == ERROR_SUCCESS && val_type == REG_SZ, "无法读取 {name} (Windows: {rc})");
        if byte_len == 0 { return Ok(None); }
        let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                ptr::null_mut(),
                &mut val_type,
                buf.as_mut_ptr() as *mut u8,
                &mut byte_len,
            )
        };
        anyhow::ensure!(rc == ERROR_SUCCESS && val_type == REG_SZ, "无法读取 {name} (Windows: {rc})");
        buf.truncate(byte_len as usize / 2);
        while buf.last() == Some(&0) {
            buf.pop();
        }
        let value = String::from_utf16(&buf)?;
        Ok((!value.is_empty()).then_some(value))
    }

    fn query_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let wname = to_wide(name);
        let mut val_type: u32 = 0;
        let mut val: u32 = 0;
        let mut byte_len: u32 = std::mem::size_of::<u32>() as u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                ptr::null_mut(),
                &mut val_type,
                (&mut val as *mut u32) as *mut u8,
                &mut byte_len,
            )
        };
        if rc == ERROR_SUCCESS && val_type == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }

    pub fn read_inet_settings() -> Result<SysProxyState> {
        let key = open_inet_key(KEY_READ)?;
        let pac_url = query_string(key.0, "AutoConfigURL")?;
        let manual_enabled = query_dword(key.0, "ProxyEnable").unwrap_or(0) != 0;
        let manual_server = query_string(key.0, "ProxyServer").unwrap_or_default();
        Ok(SysProxyState {
            pac_url,
            manual_enabled,
            manual_server,
        })
    }

    pub fn set_pac_url(url: Option<&str>) -> Result<()> {
        let key = open_inet_key(KEY_WRITE)?;
        let wname = to_wide("AutoConfigURL");
        match url {
            Some(u) if !u.trim().is_empty() => {
                let wval = to_wide(u.trim());
                let byte_len = (wval.len() * std::mem::size_of::<u16>()) as u32;
                let rc = unsafe {
                    RegSetValueExW(
                        key.0,
                        wname.as_ptr(),
                        0,
                        REG_SZ,
                        wval.as_ptr() as *const u8,
                        byte_len,
                    )
                };
                if rc != ERROR_SUCCESS {
                    return Err(anyhow!("RegSetValueExW(AutoConfigURL) failed: {}", rc));
                }
            }
            _ => {
                let rc = unsafe { RegDeleteValueW(key.0, wname.as_ptr()) };
                if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                    return Err(anyhow!("RegDeleteValueW(AutoConfigURL) failed: {}", rc));
                }
            }
        }
        unsafe {
            InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, ptr::null_mut(), 0);
            InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null_mut(), 0);
        }
        Ok(())
    }

    struct ClipboardOwner(HWND);
    impl ClipboardOwner {
        fn new() -> Result<Self> {
            let class = to_wide("STATIC");
            // A hidden, thread-owned native window satisfies the clipboard ownership contract.
            let hwnd = unsafe { CreateWindowExW(0, class.as_ptr(), ptr::null(), WS_POPUP,
                0, 0, 0, 0, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null()) };
            if hwnd.is_null() { return Err(std::io::Error::last_os_error().into()); }
            Ok(Self(hwnd))
        }
    }
    impl Drop for ClipboardOwner {
        fn drop(&mut self) { unsafe { DestroyWindow(self.0); } }
    }

    pub fn copy_to_clipboard(text: &str) -> Result<()> {
        anyhow::ensure!(!text.contains('\0'), "剪贴板文本不能包含 NUL");
        let owner = ClipboardOwner::new()?;
        let wide = to_wide(text);
        let bytes = wide.len() * std::mem::size_of::<u16>();
        unsafe {
            let memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if memory.is_null() { return Err(std::io::Error::last_os_error().into()); }
            let dest = GlobalLock(memory);
            if dest.is_null() {
                let error = std::io::Error::last_os_error();
                GlobalFree(memory);
                return Err(error.into());
            }
            ptr::copy_nonoverlapping(wide.as_ptr(), dest.cast::<u16>(), wide.len());
            GlobalUnlock(memory);
            if OpenClipboard(owner.0) == 0 {
                let error = std::io::Error::last_os_error();
                GlobalFree(memory);
                return Err(error.into());
            }
            let result = if EmptyClipboard() != 0 && !SetClipboardData(CF_UNICODETEXT, memory).is_null() {
                Ok(()) // Windows owns the memory now.
            } else {
                let error = std::io::Error::last_os_error();
                GlobalFree(memory);
                Err(error.into())
            };
            CloseClipboard();
            result
        }
    }

    #[test]
    fn native_clipboard_has_a_real_owner_window() {
        assert!(!ClipboardOwner::new().unwrap().0.is_null());
    }
}
