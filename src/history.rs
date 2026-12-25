use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const MAX_HISTORY_ENTRIES: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub route: String,
    pub duration_ms: u64,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct HistoryStore {
    next_id: Arc<AtomicU64>,
    entries: Arc<Mutex<VecDeque<HistoryEntry>>>,
}

impl Default for HistoryStore {
    fn default() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            entries: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_HISTORY_ENTRIES))),
        }
    }
}

impl HistoryStore {
    pub(crate) fn record_http(
        &self,
        method: &hyper::Method,
        host: &str,
        path: &str,
        status: hyper::StatusCode,
        route: &str,
        started: Instant,
    ) {
        self.push(HistoryEntry {
            id: 0,
            timestamp_ms: timestamp_ms(),
            method: method.to_string(),
            host: host.to_owned(),
            path: path.to_owned(),
            status: Some(status.as_u16()),
            route: route.to_owned(),
            duration_ms: started.elapsed().as_millis() as u64,
            error: if route == "blocked" {
                Some("因 URL 内嵌凭据或异常请求体被本地策略拦截".to_string())
            } else {
                status.is_server_error().then(|| format!("HTTP {}", status.as_u16()))
            },
        });
    }

    pub(crate) fn record_connection(
        &self,
        method: &str,
        host: &str,
        route: &str,
        started: Instant,
        error: Option<&'static str>,
    ) {
        self.push(HistoryEntry {
            id: 0,
            timestamp_ms: timestamp_ms(),
            method: method.to_owned(),
            host: host.to_owned(),
            path: String::new(),
            status: None,
            route: route.to_owned(),
            duration_ms: started.elapsed().as_millis() as u64,
            error: error.map(str::to_owned),
        });
    }

    pub fn push(&self, mut entry: HistoryEntry) {
        entry.id = self.next_id.fetch_add(1, Ordering::Relaxed);
        entry.host = sanitize_host(&entry.host);
        entry.path = sanitize_path(&entry.path);
        entry.method.truncate(16);
        entry.route.truncate(24);
        entry.error = entry.error.map(|mut error| {
            error.truncate(160);
            error
        });
        let mut entries = self.entries.lock().unwrap();
        entries.push_front(entry);
        entries.truncate(MAX_HISTORY_ENTRIES);
    }

    pub fn snapshot(&self) -> Vec<HistoryEntry> {
        self.entries.lock().unwrap().iter().cloned().collect()
    }

    pub fn clear(&self) {
        self.entries.lock().unwrap().clear();
    }
}

pub(crate) fn is_peer_closed_error(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    ) {
        return true;
    }
    let text = error.to_string().to_ascii_lowercase();
    text.contains("unexpected eof")
        || text.contains("unexpected end")
        || text.contains("handshake eof")
        || text.contains("connection reset")
        || text.contains("kind(unexpectedeof)")
        || text.contains("closenotify")
        || text.contains("os error 10054")
        || text.contains("os error 10053")
}

pub(crate) fn tls_handshake_error_for_stage(
    error: &std::io::Error,
    after_client_hello: bool,
) -> &'static str {
    let text = error.to_string().to_ascii_lowercase();
    if text.contains("unknownissuer")
        || text.contains("unknown ca")
        || text.contains("unknownca")
        || text.contains("certificate")
        || text.contains("alertreceived(unknownca)")
        || text.contains("received fatal alert: unknownca")
    {
        "客户端不信任代理 Root CA"
    } else if is_peer_closed_error(error) {
        if after_client_hello {
            "客户端可能不信任代理 Root CA（证书校验后关闭连接）"
        } else {
            "客户端在 TLS 握手完成前关闭连接"
        }
    } else {
        "TLS 握手失败"
    }
}

fn timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn sanitize_host(value: &str) -> String {
    value.rsplit('@').next().unwrap_or_default().chars().take(255).collect()
}

fn sanitize_path(value: &str) -> String {
    let path = value.split('?').next().unwrap_or(value);
    path.chars().take(512).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_is_newest_first_bounded_and_does_not_store_queries() {
        let history = HistoryStore::default();
        for i in 0..(MAX_HISTORY_ENTRIES + 7) {
            history.push(HistoryEntry {
                id: 0,
                timestamp_ms: i as u64,
                method: "GET".into(),
                host: "github.com".into(),
                path: format!("/repo/file?token=secret-{i}"),
                status: Some(200),
                route: "xget".into(),
                duration_ms: 3,
                error: None,
            });
        }
        let entries = history.snapshot();
        assert_eq!(entries.len(), MAX_HISTORY_ENTRIES);
        assert_eq!(entries[0].timestamp_ms, (MAX_HISTORY_ENTRIES + 6) as u64);
        assert_eq!(entries[0].path, "/repo/file");
        assert_eq!(entries[0].id, MAX_HISTORY_ENTRIES as u64 + 7);
    }

    #[test]
    fn history_clear_removes_all_entries() {
        let history = HistoryStore::default();
        history.push(HistoryEntry {
            id: 0,
            timestamp_ms: 0,
            method: "GET".into(),
            host: "example.com".into(),
            path: "/".into(),
            status: Some(200),
            route: "direct".into(),
            duration_ms: 1,
            error: None,
        });
        history.clear();
        assert!(history.snapshot().is_empty());
    }

    #[test]
    fn tls_handshake_error_distinguishes_post_cert_eof_and_windows_reset() {
        let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "tls handshake eof");
        assert_eq!(
            tls_handshake_error_for_stage(&eof, false),
            "客户端在 TLS 握手完成前关闭连接"
        );
        assert!(
            tls_handshake_error_for_stage(&eof, true).contains("Root CA"),
            "post-ClientHello EOF should hint at Root CA / cert rejection"
        );
        let win_reset = std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "远程主机强迫关闭了一个现有的连接。 (os error 10054)",
        );
        assert!(
            tls_handshake_error_for_stage(&win_reset, true).contains("Root CA"),
            "localized Windows ConnectionReset after cert should hint at Root CA / cert rejection"
        );
        assert_eq!(
            tls_handshake_error_for_stage(&win_reset, false),
            "客户端在 TLS 握手完成前关闭连接"
        );
        let close_notify = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "received fatal alert: CloseNotify",
        );
        assert!(
            tls_handshake_error_for_stage(&close_notify, true).contains("Root CA"),
            "post-ClientHello CloseNotify should hint at Root CA / cert rejection"
        );
    }
}
