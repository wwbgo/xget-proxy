use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct ProxyStats {
    pub requests_total: AtomicU64,
    pub requests_xget: AtomicU64,
    pub requests_passthrough: AtomicU64,
    pub retries_total: AtomicU64,
    pub rate_limited_429: AtomicU64,
    pub upstream_errors: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub requests_total: u64,
    pub requests_xget: u64,
    pub requests_passthrough: u64,
    pub retries_total: u64,
    pub rate_limited_429: u64,
    pub upstream_errors: u64,
}

impl ProxyStats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            requests_xget: self.requests_xget.load(Ordering::Relaxed),
            requests_passthrough: self.requests_passthrough.load(Ordering::Relaxed),
            retries_total: self.retries_total.load(Ordering::Relaxed),
            rate_limited_429: self.rate_limited_429.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
        }
    }
}
