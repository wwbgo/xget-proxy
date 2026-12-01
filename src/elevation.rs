use anyhow::{anyhow, Context, Result};
use std::ffi::{OsStr, OsString};
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

const SW_SHOWNORMAL: i32 = 1;

/// Relaunch the current executable through UAC when it is not elevated.
/// Returns true when a replacement process was started and the caller should exit.
pub fn relaunch_elevated(args: impl IntoIterator<Item = OsString>) -> Result<bool> {
    if unsafe { IsUserAnAdmin() } != 0 {
        return Ok(false);
    }

    let exe = std::env::current_exe().context("无法获取当前程序路径")?;
    let params = args.into_iter().map(|arg| quote_windows_arg(&arg)).collect::<Vec<_>>().join(" ");
    let verb = wide("runas");
    let file = wide(exe.as_os_str());
    let params = wide(&params);
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize <= 32 {
        return Err(anyhow!("管理员权限启动失败或用户取消了 UAC 确认"));
    }
    Ok(true)
}

pub fn show_elevation_error(message: &str) {
    let title = wide("xget-proxy");
    let text = wide(message);
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(once(0)).collect()
}

fn quote_windows_arg(value: &OsStr) -> String {
    let text = value.to_string_lossy();
    if !text.is_empty() && !text.chars().any(|c| c.is_whitespace() || c == '"') {
        return text.into_owned();
    }
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in text.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                slashes = 0;
                out.push(c);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::quote_windows_arg;
    use std::ffi::OsStr;

    #[test]
    fn windows_arguments_are_quoted_without_changing_content() {
        assert_eq!(quote_windows_arg(OsStr::new("--minimized")), "--minimized");
        assert_eq!(quote_windows_arg(OsStr::new("C:\\Program Files\\xget-proxy.toml")), "\"C:\\Program Files\\xget-proxy.toml\"");
        assert_eq!(quote_windows_arg(OsStr::new("a\\\"b")), "\"a\\\\\\\"b\"");
    }
}
