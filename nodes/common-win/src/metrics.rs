use std::sync::atomic::{AtomicU64, Ordering};

/// Strictly anonymous Zero-PII server health counters (no IPs, no QueueIds, no usernames).
#[derive(Debug, Default)]
pub struct ZeroPiiMetrics {
    packets_processed: AtomicU64,
    packets_rejected: AtomicU64,
    active_items: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub packets_processed: u64,
    pub packets_rejected: u64,
    pub active_items: u64,
}

impl ZeroPiiMetrics {
    pub fn record_processed(&self) {
        self.packets_processed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rejected(&self) {
        self.packets_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_active_items(&self, count: u64) {
        self.active_items.store(count, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            packets_processed: self.packets_processed.load(Ordering::Relaxed),
            packets_rejected: self.packets_rejected.load(Ordering::Relaxed),
            active_items: self.active_items.load(Ordering::Relaxed),
        }
    }
}
