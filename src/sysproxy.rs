use anyhow::{anyhow, Result};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone, Default, Serialize)]
pub struct SysProxyState {
    pub pac_url: Option<String>,
    pub manual_enabled: bool,
    pub manual_server: Option<String>,
}

trait PacStore: Send + Sync {
    fn read(&self) -> Result<SysProxyState>;
    fn write(&self, url: Option<&str>) -> Result<()>;
}

struct WindowsPacStore;
impl PacStore for WindowsPacStore {
    fn read(&self) -> Result<SysProxyState> { read_windows_inet_settings() }
    fn write(&self, url: Option<&str>) -> Result<()> { set_windows_pac_url(url) }
}

/// Owns the temporary current-user PAC setting.
pub struct SysProxyManager {
    store: Box<dyn PacStore>,
    inner: Mutex<ManagedPac>,
}
impl Default for SysProxyManager {
    fn default() -> Self {
        Self { store: Box::new(WindowsPacStore), inner: Mutex::default() }
    }
}

#[derive(Default)]
struct ManagedPac {
    active_url: Option<String>,
    previous_url: Option<String>,
}

impl SysProxyManager {
    pub fn read_system_state(&self) -> SysProxyState {
        self.store.read().unwrap_or_default()
    }

    pub fn is_managed_active(&self) -> bool {
        let state = self.inner.lock().unwrap();
        state.active_url.as_ref().is_some_and(|url| self.read_system_state().pac_url.as_ref() == Some(url))
    }

    pub fn enable_pac(&self, pac_url: &str) -> Result<()> {
        self.enable(pac_url, None)
    }

    fn enable(&self, pac_url: &str, expected_previous: Option<&Option<String>>) -> Result<()> {
        let mut state = self.inner.lock().unwrap();
        let current = self.store.read()?.pac_url;
        if let Some(expected) = expected_previous {
            anyhow::ensure!(&current == expected, "系统 PAC 已被其他程序修改，未覆盖该设置");
        }
        if state.active_url.as_ref() != current.as_ref() || state.active_url.is_none() {
            if current.as_deref() == Some(pac_url) {
                return Err(anyhow!("此 PAC 已由系统配置，未接管原有设置"));
            }
            state.previous_url = current;
            state.active_url = None;
        }
        self.store.write(Some(pac_url))?;
        state.active_url = Some(pac_url.to_owned());
        anyhow::ensure!(self.store.read()?.pac_url.as_deref() == Some(pac_url), "系统 PAC 设置未生效");
        Ok(())
    }

    pub(crate) fn resume_pac(&self, url: &str, previous: &Option<String>) -> Result<()> {
        self.enable(url, Some(previous))
    }

    pub fn disable_pac(&self) -> Result<()> {
        self.release_pac().map(|_| ())
    }

    // Some(None) means our PAC was removed and there was no previous setting.
    pub(crate) fn release_pac(&self) -> Result<Option<Option<String>>> {
        let mut state = self.inner.lock().unwrap();
        let Some(ref owned) = state.active_url else { return Ok(None) };
        if self.store.read()?.pac_url.as_ref() != Some(owned) {
            *state = ManagedPac::default();
            return Ok(None);
        }
        let previous = state.previous_url.clone();
        self.store.write(previous.as_deref())?;
        anyhow::ensure!(self.store.read()?.pac_url == previous, "未能确认原有系统 PAC 已恢复");
        *state = ManagedPac::default();
        Ok(Some(previous))
    }


}

#[cfg(test)]
mod pac_tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Default)]
    struct Store(Mutex<(Option<String>, bool)>);
    impl PacStore for Arc<Store> {
        fn read(&self) -> Result<SysProxyState> {
            Ok(SysProxyState { pac_url: self.0.lock().unwrap().0.clone(), ..Default::default() })
        }
        fn write(&self, url: Option<&str>) -> Result<()> {
            let mut data = self.0.lock().unwrap();
            anyhow::ensure!(!data.1, "simulated Windows write failure");
            data.0 = url.map(str::to_owned);
            Ok(())
        }
    }

    #[test]
    fn restore_preserves_external_changes_and_can_retry_failed_write() {
        let store = Arc::new(Store::default());
        let manager = SysProxyManager { store: Box::new(store.clone()), inner: Mutex::default() };
        let original = "http://original.invalid/proxy.pac";
        let external = "http://external.invalid/proxy.pac";
        let ours = "http://127.0.0.1:17890/proxy.pac";
        store.write(Some(original)).unwrap();
        manager.disable_pac().unwrap();
        assert_eq!(store.read().unwrap().pac_url.as_deref(), Some(original));
        manager.enable_pac(ours).unwrap();
        store.write(Some(external)).unwrap();
        manager.disable_pac().unwrap();
        assert_eq!(store.read().unwrap().pac_url.as_deref(), Some(external));
        manager.enable_pac(ours).unwrap();
        store.0.lock().unwrap().1 = true;
        assert!(manager.disable_pac().is_err());
        assert!(manager.is_managed_active());
        store.0.lock().unwrap().1 = false;
        manager.disable_pac().unwrap();
        assert_eq!(store.read().unwrap().pac_url.as_deref(), Some(external));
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
    #[cfg(not(any(windows, target_os = "macos")))]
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
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = path;
        Err(anyhow!("open_in_shell is unavailable on this OS"))
    }
}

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
