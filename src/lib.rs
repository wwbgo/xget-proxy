pub mod ca;
pub mod cli;
pub mod config;
pub mod controller;
#[cfg(windows)]
pub mod elevation;
#[cfg(target_os = "macos")]
mod macos;
pub mod gui;
pub mod history;
pub mod hosts;
#[cfg(any(target_os = "linux", test))]
pub mod linux;
pub mod proxy_http;
pub mod proxy_transparent;
pub mod router;
pub mod stats;
pub mod sysproxy;
pub mod ui_server;
pub mod upstream;

pub(crate) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
