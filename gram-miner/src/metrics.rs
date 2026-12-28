//! Lock-light mining telemetry shared by every worker thread.
//!
//! `MinerMetrics` is always held behind an `Arc` so the engine, the RPC /
//! Stratum loops and an operator-facing status task can read the same counters.
//! Workers only touch an atomic and, once per hash at most, a tiny rolling
//! hashrate ring; no allocation happens on the hot path.

use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Number of one-second buckets kept for the rolling hashrate.
pub const HASHRATE_WINDOW_SECS: usize = 16;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug, Default)]
struct ActiveJob {
    generation: u64,
    job_id: Option<String>,
}

#[derive(Debug)]
struct RateWindow {
    /// Wall-clock second (relative to `started`) of the newest written bucket.
    epoch: u64,
    buckets: [u64; HASHRATE_WINDOW_SECS],
}

/// Atomic counters plus a rolling hashrate for one [`crate::Miner`].
///
/// Field meanings:
/// * `hashes_total` — Argon2d attempts evaluated by the backend.
/// * `hashrate_hps` — hashes per second over the trailing
///   [`HASHRATE_WINDOW_SECS`] second window.
/// * `shares_accepted` / `shares_rejected` — server verdicts recorded by the
///   solo or Stratum session loop.
/// * `blocks_found` — network-target-meeting candidates found locally and
///   confirmed by the host-side frozen `gram-pow` cross-check. The solo loop
///   increments `shares_accepted` separately when `submitblock` accepts one.
/// * `active_job_id` — identifier of the job currently being mined, if any.
/// * `threads` — number of worker threads configured for this miner.
#[derive(Debug)]
pub struct MinerMetrics {
    started: Instant,
    hashes_total: AtomicU64,
    shares_accepted: AtomicU64,
    shares_rejected: AtomicU64,
    blocks_found: AtomicU64,
    crosscheck_failures: AtomicU64,
    backend_errors: AtomicU64,
    threads: AtomicUsize,
    next_generation: AtomicU64,
    active: Mutex<ActiveJob>,
    rate: Mutex<RateWindow>,
}

/// Serializable point-in-time copy of [`MinerMetrics`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MinerMetricsSnapshot {
    /// Total Argon2d attempts evaluated by the backend.
    pub hashes_total: u64,
    /// Rolling hashes per second.
    pub hashrate_hps: f64,
    /// Share/block submissions accepted by the server.
    pub shares_accepted: u64,
    /// Share/block submissions rejected by the server.
    pub shares_rejected: u64,
    /// Locally found, host-verified candidates meeting the network target.
    pub blocks_found: u64,
    /// Candidates whose backend output disagreed with frozen `gram-pow`.
    pub crosscheck_failures: u64,
    /// Backend failures reported by workers.
    pub backend_errors: u64,
    /// Identifier of the job currently active, if any.
    pub active_job_id: Option<String>,
    /// Configured worker thread count.
    pub threads: usize,
}

impl MinerMetrics {
    /// Create zeroed metrics for a miner configured with `threads` workers.
    pub fn new(threads: usize) -> Self {
        Self {
            started: Instant::now(),
            hashes_total: AtomicU64::new(0),
            shares_accepted: AtomicU64::new(0),
            shares_rejected: AtomicU64::new(0),
            blocks_found: AtomicU64::new(0),
            crosscheck_failures: AtomicU64::new(0),
            backend_errors: AtomicU64::new(0),
            threads: AtomicUsize::new(threads),
            next_generation: AtomicU64::new(1),
            active: Mutex::new(ActiveJob::default()),
            rate: Mutex::new(RateWindow {
                epoch: 0,
                buckets: [0; HASHRATE_WINDOW_SECS],
            }),
        }
    }

    /// Update the configured worker thread count.
    pub fn set_threads(&self, threads: usize) {
        self.threads.store(threads, Ordering::Relaxed);
    }

    /// Record `hashes` evaluated attempts and roll the hashrate ring.
    pub fn record_hashes(&self, hashes: u64) {
        if hashes == 0 {
            return;
        }
        self.hashes_total.fetch_add(hashes, Ordering::Relaxed);
        let epoch = self.started.elapsed().as_secs();
        let mut rate = lock(&self.rate);
        let gap = epoch.saturating_sub(rate.epoch);
        if gap == 0 {
            // Same bucket.
        } else if gap >= HASHRATE_WINDOW_SECS as u64 {
            rate.buckets = [0; HASHRATE_WINDOW_SECS];
        } else {
            for step in 1..=gap {
                let slot = ((rate.epoch + step) as usize) % HASHRATE_WINDOW_SECS;
                rate.buckets[slot] = 0;
            }
        }
        rate.epoch = epoch;
        let slot = (epoch as usize) % HASHRATE_WINDOW_SECS;
        rate.buckets[slot] = rate.buckets[slot].saturating_add(hashes);
    }

    /// Rolling hashes per second over the trailing window.
    ///
    /// The window is shortened to the elapsed lifetime during the first
    /// seconds so a young miner does not report an artificially low rate.
    pub fn hashrate_hps(&self) -> f64 {
        let now = self.started.elapsed().as_secs();
        let rate = lock(&self.rate);
        if rate.epoch == 0 && rate.buckets.iter().all(|&bucket| bucket == 0) {
            return 0.0;
        }
        let newest = rate.epoch.min(now);
        if now > newest.saturating_add(HASHRATE_WINDOW_SECS as u64) {
            return 0.0;
        }
        let start = newest.saturating_sub((HASHRATE_WINDOW_SECS as u64).saturating_sub(1));
        let mut sum = 0u64;
        for epoch in start..=newest {
            sum = sum.saturating_add(rate.buckets[(epoch as usize) % HASHRATE_WINDOW_SECS]);
        }
        let seconds = (now.max(newest) + 1).saturating_sub(start).max(1);
        sum as f64 / seconds as f64
    }

    /// Total Argon2d attempts evaluated.
    pub fn hashes_total(&self) -> u64 {
        self.hashes_total.load(Ordering::Relaxed)
    }

    /// Server-accepted share/block submissions.
    pub fn shares_accepted(&self) -> u64 {
        self.shares_accepted.load(Ordering::Relaxed)
    }

    /// Server-rejected share/block submissions.
    pub fn shares_rejected(&self) -> u64 {
        self.shares_rejected.load(Ordering::Relaxed)
    }

    /// Locally found, host-verified network-target-meeting candidates.
    pub fn blocks_found(&self) -> u64 {
        self.blocks_found.load(Ordering::Relaxed)
    }

    /// Candidates rejected by the host-side frozen `gram-pow` cross-check.
    pub fn crosscheck_failures(&self) -> u64 {
        self.crosscheck_failures.load(Ordering::Relaxed)
    }

    /// Worker backend failures.
    pub fn backend_errors(&self) -> u64 {
        self.backend_errors.load(Ordering::Relaxed)
    }

    /// Identifier of the job currently being mined, if any.
    pub fn active_job_id(&self) -> Option<String> {
        lock(&self.active).job_id.clone()
    }

    /// Configured worker thread count.
    pub fn threads(&self) -> usize {
        self.threads.load(Ordering::Relaxed)
    }

    /// Mark a job as active. Returns the generation token that must be handed
    /// back to [`Self::finish_job`] when the job's workers are gone.
    pub fn begin_job(&self, job_id: &str) -> u64 {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let mut active = lock(&self.active);
        active.generation = generation;
        active.job_id = Some(job_id.to_string());
        generation
    }

    /// Clear the active job if `generation` is still the newest begun job.
    pub fn finish_job(&self, generation: u64) {
        let mut active = lock(&self.active);
        if active.generation == generation {
            active.job_id = None;
        }
    }

    /// Record one accepted share/block submission.
    pub fn record_share_accepted(&self) {
        self.shares_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one rejected share/block submission.
    pub fn record_share_rejected(&self) {
        self.shares_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one locally found network-target-meeting candidate.
    pub fn record_block_found(&self) {
        self.blocks_found.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one host-side cross-check disagreement.
    pub fn record_crosscheck_failure(&self) {
        self.crosscheck_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one backend failure.
    pub fn record_backend_error(&self) {
        self.backend_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Consistent-enough point-in-time snapshot for status output.
    pub fn snapshot(&self) -> MinerMetricsSnapshot {
        MinerMetricsSnapshot {
            hashes_total: self.hashes_total(),
            hashrate_hps: self.hashrate_hps(),
            shares_accepted: self.shares_accepted(),
            shares_rejected: self.shares_rejected(),
            blocks_found: self.blocks_found(),
            crosscheck_failures: self.crosscheck_failures(),
            backend_errors: self.backend_errors(),
            active_job_id: self.active_job_id(),
            threads: self.threads(),
        }
    }
}

impl fmt::Display for MinerMetricsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hashes={} hashrate={:.2} H/s accepted={} rejected={} blocks={} threads={} job={}",
            self.hashes_total,
            self.hashrate_hps,
            self.shares_accepted,
            self.shares_rejected,
            self.blocks_found,
            self.threads,
            self.active_job_id.as_deref().unwrap_or("-")
        )
    }
}

/// Convenience alias for the shared telemetry handle used by all public APIs.
pub type SharedMetrics = Arc<MinerMetrics>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_active_job_generation() {
        let metrics = MinerMetrics::new(3);
        assert_eq!(metrics.threads(), 3);
        assert_eq!(metrics.active_job_id(), None);
        let first = metrics.begin_job("job-a");
        assert_eq!(metrics.active_job_id().as_deref(), Some("job-a"));
        let second = metrics.begin_job("job-b");
        // Finishing the superseded job must not clear the new active job.
        metrics.finish_job(first);
        assert_eq!(metrics.active_job_id().as_deref(), Some("job-b"));
        metrics.finish_job(second);
        assert_eq!(metrics.active_job_id(), None);

        metrics.record_hashes(10);
        assert_eq!(metrics.hashes_total(), 10);
        assert!(metrics.hashrate_hps() > 0.0);
        metrics.record_share_accepted();
        metrics.record_share_rejected();
        metrics.record_block_found();
        metrics.record_crosscheck_failure();
        metrics.record_backend_error();
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.hashes_total, 10);
        assert_eq!(snapshot.shares_accepted, 1);
        assert_eq!(snapshot.shares_rejected, 1);
        assert_eq!(snapshot.blocks_found, 1);
        assert_eq!(snapshot.crosscheck_failures, 1);
        assert_eq!(snapshot.backend_errors, 1);
        assert_eq!(snapshot.threads, 3);
        assert_eq!(snapshot.active_job_id, None);
    }

    #[test]
    fn idle_hashrate_is_zero() {
        let metrics = MinerMetrics::new(1);
        assert_eq!(metrics.hashrate_hps(), 0.0);
    }
}
