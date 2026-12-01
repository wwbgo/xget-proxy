#![cfg(windows)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use windows_sys::Win32::UI::{
    Shell::ExtractIconExW,
    WindowsAndMessaging::{DestroyIcon, PrivateExtractIconsW},
};

#[test]
fn windows_shell_extracts_icons_from_both_executables() {
    for exe in [
        env!("CARGO_BIN_EXE_xget-proxy"),
        env!("CARGO_BIN_EXE_xget-proxy-gui"),
    ] {
        let path: Vec<u16> = OsStr::new(exe).encode_wide().chain([0]).collect();
        let groups = unsafe { ExtractIconExW(path.as_ptr(), -1, null_mut(), null_mut(), 0) };
        assert_eq!(groups, 1, "{exe} must have one application icon group");

        for size in [16, 32, 48, 256] {
            let mut icon = null_mut();
            let mut resource_id = 0;
            let count = unsafe {
                PrivateExtractIconsW(
                    path.as_ptr(),
                    0,
                    size,
                    size,
                    &mut icon,
                    &mut resource_id,
                    1,
                    0,
                )
            };
            let extracted = !icon.is_null();
            if extracted {
                unsafe { DestroyIcon(icon) };
            }
            assert!(
                count == 1 && extracted,
                "could not extract {size}px icon from {exe}"
            );
        }
    }
}
