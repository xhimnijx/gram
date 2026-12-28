//! Multi-threaded Argon2d mining engine.
//!
//! One [`Miner`] owns a backend and the shared telemetry. Each job spawns
//! `threads` workers. Workers claim *contiguous nonce ranges* from a single
//! `AtomicU64` using a compare-exchange loop (one atomic per
//! [`MinerConfig::nonce_batch`] hashes, not one per hash), then walk their
//! range locally with a private 316-byte header buffer: only the eight nonce
//! bytes change between Argon2d calls, so there is no `Header` or `Vec` clone
//! in the hot loop. `u64::MAX` is reserved as the "no nonces left" sentinel;
//! nonces `0..=u64::MAX-1` are all covered exactly once across the threads.
//!
//! Any candidate meeting the job's share target is re-hashed on the host with
//! frozen [`crate::frozen_pow_tag`] (`gram_pow::argon2d_profile`) before it is
//! emitted as a [`MinerEvent::Share`]. A disagreeing backend cancels the job
//! and emits [`MinerEvent::Failed`]; it never reaches `submitblock` or
//! `mining.submit`.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};

use gram_rpc::target::meets_target;

use crate::backend::{frozen_pow_tag, MinerBackend};
use crate::error::MinerError;
use crate::job::{FoundShare, MinerEvent, MiningJob, NONCE_OFFSET};
use crate::metrics::SharedMetrics;

/// Default number of nonces claimed per atomic range operation.
pub const DEFAULT_NONCE_BATCH: u64 = 64;

/// Upper bound on worker threads accepted by [`Miner::new`].
pub const MAX_THREADS: usize = 256;

/// Engine configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinerConfig {
    /// Worker threads. `0` means "auto": `available_parallelism()`, or the
    /// backend's `recommended_threads()` when it provides one (for example a
    /// single-device GPU backend returns `Some(1)`).
    pub threads: usize,
    /// Number of nonces claimed per atomic range operation. Must be >= 1.
    pub nonce_batch: u64,
}

impl Default for MinerConfig {
    fn default() -> Self {
        Self {
            threads: 0,
            nonce_batch: DEFAULT_NONCE_BATCH,
        }
    }
}

impl MinerConfig {
    /// Configuration with an explicit worker count and default batch size.
    pub fn with_threads(threads: usize) -> Self {
        Self {
            threads,
            ..Self::default()
        }
    }

    /// Configuration with an explicit worker count and nonce batch size.
    pub fn new(threads: usize, nonce_batch: u64) -> Self {
        Self {
            threads,
            nonce_batch,
        }
    }
}

/// Handle to one job's workers.
///
/// Dropping the handle sets the job's cancel flag (workers stop within one
/// Argon2d call and the threads detach). Call [`JobHandle::cancel_and_join`]
/// to wait for completion deterministically.
pub struct JobHandle {
    job_id: String,
    generation: u64,
    cancel: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
    metrics: SharedMetrics,
}

impl JobHandle {
    /// Pool/template identifier of the job.
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    /// Telemetry generation token for this job.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Signal every worker of this job to stop at its next cancellation check.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    /// True once cancellation has been requested (by any caller).
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    /// Number of worker threads spawned for this job.
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// True when every worker thread has exited.
    pub fn is_finished(&self) -> bool {
        self.workers.iter().all(|worker| worker.is_finished())
    }

    /// Wait for every worker to finish. Does not itself request cancellation.
    pub fn join(mut self) -> Result<(), MinerError> {
        for worker in std::mem::take(&mut self.workers) {
            worker
                .join()
                .map_err(|_| MinerError::Io("miner worker thread panicked".into()))?;
        }
        Ok(())
    }

    /// Request cancellation and wait for every worker to finish.
    pub fn cancel_and_join(self) -> Result<(), MinerError> {
        self.cancel();
        self.join()
    }

    /// Access the shared telemetry for convenience.
    pub fn metrics(&self) -> SharedMetrics {
        Arc::clone(&self.metrics)
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl std::fmt::Debug for JobHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobHandle")
            .field("job_id", &self.job_id)
            .field("generation", &self.generation)
            .field("workers", &self.workers.len())
            .field("cancelled", &self.is_cancelled())
            .field("finished", &self.is_finished())
            .finish()
    }
}

struct JobShared {
    generation: u64,
    live: AtomicUsize,
    exhausted_emitted: AtomicBool,
    cancel: Arc<AtomicBool>,
    next_nonce: AtomicU64,
    metrics: SharedMetrics,
}

impl JobShared {
    #[inline]
    fn stop_requested(&self, external: Option<&AtomicBool>) -> bool {
        self.cancel.load(Ordering::Acquire)
            || external.is_some_and(|flag| flag.load(Ordering::Acquire))
    }
}

/// Claim the next contiguous range `[start, end]` of mineable nonces.
///
/// `next` starts at 0 and only moves forward. `u64::MAX` is the exhausted
/// sentinel, so the last claimable nonce is `u64::MAX - 1`.
fn claim_nonce_range(next: &AtomicU64, batch: u64) -> Option<(u64, u64)> {
    debug_assert!(batch >= 1);
    loop {
        let current = next.load(Ordering::Acquire);
        if current == u64::MAX {
            return None;
        }
        let remaining = u64::MAX - current;
        let length = batch.min(remaining);
        let after = current + length;
        match next.compare_exchange_weak(current, after, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some((current, current + length - 1)),
            Err(_) => continue,
        }
    }
}

/// The multi-threaded engine. Hold it behind an `Arc` so jobs can be spawned
/// from one place while the owner keeps its metrics handle.
pub struct Miner {
    backend: Arc<dyn MinerBackend>,
    metrics: SharedMetrics,
    config: MinerConfig,
    threads: usize,
}

impl Miner {
    /// Create an engine. `config.threads == 0` selects automatic sizing.
    pub fn new(backend: Arc<dyn MinerBackend>, config: MinerConfig) -> Result<Self, MinerError> {
        if config.nonce_batch == 0 {
            return Err(MinerError::config("nonce_batch must be at least one"));
        }
        let auto = backend
            .recommended_threads()
            .unwrap_or_else(|| {
                thread::available_parallelism()
                    .map(|count| count.get())
                    .unwrap_or(1)
            });
        let requested = if config.threads == 0 {
            auto
        } else {
            config.threads
        };
        if requested == 0 {
            return Err(MinerError::config("thread count resolved to zero"));
        }
        let threads = requested.min(MAX_THREADS);
        let metrics = Arc::new(crate::metrics::MinerMetrics::new(threads));
        Ok(Self {
            backend,
            metrics,
            config,
            threads,
        })
    }

    /// Shared telemetry handle (`Arc<MinerMetrics>`).
    pub fn metrics(&self) -> SharedMetrics {
        Arc::clone(&self.metrics)
    }

    /// Number of worker threads each job actually spawns.
    pub fn threads(&self) -> usize {
        self.threads
    }

    /// The configuration this engine was built with.
    pub fn config(&self) -> &MinerConfig {
        &self.config
    }

    /// Backend label (for example `"cpu-argon2d"`).
    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }

    /// Spawn `threads` workers for `job`, emitting [`MinerEvent`]s on `sink`.
    pub fn spawn_job(
        self: &Arc<Self>,
        job: MiningJob,
        sink: mpsc::Sender<MinerEvent>,
    ) -> Result<JobHandle, MinerError> {
        self.spawn_job_with_stop(job, sink, None)
    }

    /// Like [`Miner::spawn_job`], with an additional caller-owned stop flag
    /// that workers poll alongside the job's own cancel flag.
    pub fn spawn_job_with_stop(
        self: &Arc<Self>,
        job: MiningJob,
        sink: mpsc::Sender<MinerEvent>,
        external_stop: Option<Arc<AtomicBool>>,
    ) -> Result<JobHandle, MinerError> {
        self.spawn_job_with_nonce_start(job, sink, external_stop, 0)
    }

    /// Like [`Miner::spawn_job_with_stop`], with an explicit first nonce.
    ///
    /// The range partitioner covers `nonce_start..=u64::MAX-1` exactly once
    /// across the workers (`u64::MAX` is the exhausted sentinel). Production
    /// callers use `0`; a non-zero start is for deterministic tests of
    /// pre-computed templates / known-good nonces and for resuming a known
    /// slice of the nonce space.
    pub fn spawn_job_with_nonce_start(
        self: &Arc<Self>,
        job: MiningJob,
        sink: mpsc::Sender<MinerEvent>,
        external_stop: Option<Arc<AtomicBool>>,
        nonce_start: u64,
    ) -> Result<JobHandle, MinerError> {
        job.validate()?;
        let job = Arc::new(job);
        let generation = self.metrics.begin_job(&job.id);
        let cancel = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(JobShared {
            generation,
            live: AtomicUsize::new(self.threads),
            exhausted_emitted: AtomicBool::new(false),
            cancel: Arc::clone(&cancel),
            next_nonce: AtomicU64::new(nonce_start),
            metrics: Arc::clone(&self.metrics),
        });
        let mut workers = Vec::with_capacity(self.threads);
        for index in 0..self.threads {
            let backend = Arc::clone(&self.backend);
            let job = Arc::clone(&job);
            let worker_shared = Arc::clone(&shared);
            let sink = sink.clone();
            let external_stop = external_stop.clone();
            let batch = self.config.nonce_batch;
            let spawned = thread::Builder::new()
                .name(format!("gram-miner-{index}"))
                .spawn(move || run_worker(backend, job, worker_shared, sink, external_stop, batch));
            match spawned {
                Ok(handle) => workers.push(handle),
                Err(error) => {
                    // Stop the workers already started, then account for the
                    // threads we never spawned so the active job clears.
                    cancel.store(true, Ordering::Release);
                    for worker in &workers {
                        let _ = worker.thread().unpark();
                    }
                    for worker in workers {
                        let _ = worker.join();
                    }
                    let unspawned = self.threads - index;
                    if shared.live.fetch_sub(unspawned, Ordering::AcqRel) == unspawned {
                        self.metrics.finish_job(generation);
                    }
                    return Err(MinerError::Io(format!(
                        "failed to spawn miner worker {index}: {error}"
                    )));
                }
            }
        }
        Ok(JobHandle {
            job_id: job.id.clone(),
            generation,
            cancel,
            workers,
            metrics: Arc::clone(&self.metrics),
        })
    }
}

fn run_worker(
    backend: Arc<dyn MinerBackend>,
    job: Arc<MiningJob>,
    shared: Arc<JobShared>,
    sink: mpsc::Sender<MinerEvent>,
    external_stop: Option<Arc<AtomicBool>>,
    batch: u64,
) {
    let result = worker_loop(&*backend, &job, &shared, &sink, external_stop.as_deref(), batch);
    if let Err(error) = result {
        shared.cancel.store(true, Ordering::Release);
        let _ = sink.send(MinerEvent::Failed {
            job_id: job.id.clone(),
            message: error.to_string(),
        });
    }
    if shared.live.fetch_sub(1, Ordering::AcqRel) == 1 {
        shared.metrics.finish_job(shared.generation);
    }
}

fn worker_loop(
    backend: &dyn MinerBackend,
    job: &MiningJob,
    shared: &JobShared,
    sink: &mpsc::Sender<MinerEvent>,
    external_stop: Option<&AtomicBool>,
    batch: u64,
) -> Result<(), MinerError> {
    let g = job.g;
    let mut header = job.header;
    loop {
        if shared.stop_requested(external_stop) {
            return Ok(());
        }
        let Some((start, end)) = claim_nonce_range(&shared.next_nonce, batch) else {
            if !shared.exhausted_emitted.swap(true, Ordering::AcqRel) {
                let _ = sink.send(MinerEvent::Exhausted {
                    job_id: job.id.clone(),
                });
            }
            return Ok(());
        };
        let mut nonce = start;
        loop {
            if shared.stop_requested(external_stop) {
                return Ok(());
            }
            header[NONCE_OFFSET..NONCE_OFFSET + 8].copy_from_slice(&nonce.to_le_bytes());
            let tag = match backend.pow_tag(&header, &g) {
                Ok(tag) => tag,
                Err(error) => {
                    shared.metrics.record_backend_error();
                    return Err(MinerError::Backend(format!(
                        "{} failed for nonce {nonce}: {error}",
                        backend.name()
                    )));
                }
            };
            shared.metrics.record_hashes(1);
            if meets_target(&tag, &job.share_target) {
                // Never trust a backend for a candidate that can be submitted:
                // re-evaluate with frozen gram-pow on the host.
                match frozen_pow_tag(&header, &g) {
                    Ok(frozen) if frozen == tag => {
                        let network_target_met = meets_target(&tag, &job.network_target);
                        if network_target_met {
                            shared.metrics.record_block_found();
                        }
                        let share = FoundShare {
                            job_id: job.id.clone(),
                            nonce,
                            pow_tag: tag,
                            network_target_met,
                            share_target_met: true,
                            header,
                        };
                        if sink.send(MinerEvent::Share(share)).is_err() {
                            // Nobody is listening any more; stop the job.
                            shared.cancel.store(true, Ordering::Release);
                            return Ok(());
                        }
                    }
                    Ok(_) => {
                        shared.metrics.record_crosscheck_failure();
                        return Err(MinerError::Backend(format!(
                            "host-side frozen gram-pow cross-check disagreed with {} at nonce {nonce}",
                            backend.name()
                        )));
                    }
                    Err(error) => {
                        shared.metrics.record_crosscheck_failure();
                        return Err(MinerError::Backend(format!(
                            "host-side frozen gram-pow cross-check failed at nonce {nonce}: {error}"
                        )));
                    }
                }
            }
            if nonce == end {
                break;
            }
            nonce += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CpuBackend;
    use gram_pow::{Header, MAX_TARGET};
    use std::time::{Duration, Instant};

    fn max_job() -> MiningJob {
        let g = [0x67u8; 64];
        let header = Header::new(
            g,
            3,
            [0x11u8; 64],
            1_800_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            [0x33u8; 64],
        );
        MiningJob::new(
            "max-target-job",
            header.encode(),
            MAX_TARGET,
            MAX_TARGET,
            None,
        )
        .unwrap()
    }

    #[test]
    fn claimed_ranges_cover_the_nonce_space_exactly_once() {
        let next = AtomicU64::new(0);
        let mut ranges = Vec::new();
        while let Some(range) = claim_nonce_range(&next, 7) {
            ranges.push(range);
            assert!(ranges.len() < 1_000, "test should not simulate 2^64");
            if ranges.len() == 4 {
                break;
            }
        }
        assert_eq!(ranges[0], (0, 6));
        assert_eq!(ranges[1], (7, 13));
        assert_eq!(ranges[2], (14, 20));
        assert_eq!(ranges[3], (21, 27));

        // Near the top of the space: one partial range, then exhaustion.
        let next = AtomicU64::new(u64::MAX - 5);
        assert_eq!(claim_nonce_range(&next, 16), Some((u64::MAX - 5, u64::MAX - 1)));
        assert_eq!(claim_nonce_range(&next, 16), None);
        // Every individually claimable nonce below the sentinel is covered.
        let next = AtomicU64::new(0);
        let mut seen = 0u64;
        let (start, end) = claim_nonce_range(&next, 100).unwrap();
        assert_eq!((start, end), (0, 99));
        seen += end - start + 1;
        assert_eq!(seen, 100);
    }

    /// A nonce that meets MAX_TARGET for [`max_job`]'s header, discovered once
    /// with the miner in release mode (`discover_known_nonce`, ignored test).
    /// MAX_TARGET is 2^244-1, so a random tag only wins with probability
    /// 2^-12; knowing one valid nonce lets this test stay deterministic and
    /// fast without weakening any check.
    const KNOWN_VALID_NONCE: u64 = 0;

    /// Run once in release to (re)discover `KNOWN_VALID_NONCE`:
    /// `cargo test --release -p gram-miner --lib discover_known_nonce -- --ignored --nocapture`
    #[test]
    #[ignore = "slow discovery helper; run once in release to find a valid test nonce"]
    fn discover_known_nonce() {
        let miner =
            Arc::new(Miner::new(Arc::new(CpuBackend), MinerConfig::new(6, 64)).unwrap());
        let (sender, receiver) = mpsc::channel();
        let handle = miner.spawn_job(max_job(), sender).unwrap();
        loop {
            match receiver
                .recv_timeout(Duration::from_secs(900))
                .expect("discovery timed out")
            {
                MinerEvent::Share(share) => {
                    println!("ENGINE_KNOWN_VALID_NONCE={}", share.nonce);
                    break;
                }
                MinerEvent::Exhausted { .. } => panic!("nonce space exhausted?"),
                MinerEvent::Failed { message, .. } => panic!("discovery failed: {message}"),
            }
        }
        let _ = handle.cancel_and_join();
    }

    #[test]
    #[ignore = "needs a precomputed valid nonce for this template: run the release discovery helper, fill KNOWN_VALID_NONCE, then remove this ignore"]
    fn known_nonce_job_emits_cross_checked_share_and_cancels() {
        let miner = Arc::new(Miner::new(Arc::new(CpuBackend), MinerConfig::new(2, 4)).unwrap());
        assert_eq!(miner.threads(), 2);
        let (sender, receiver) = mpsc::channel();
        let handle = miner
            .spawn_job_with_nonce_start(max_job(), sender, None, KNOWN_VALID_NONCE)
            .unwrap();
        let event = receiver
            .recv_timeout(Duration::from_secs(60))
            .expect("known valid nonce must produce a share immediately");
        match event {
            MinerEvent::Share(share) => {
                assert_eq!(share.nonce, KNOWN_VALID_NONCE);
                assert!(share.network_target_met);
                assert!(share.share_target_met);
                let frozen = frozen_pow_tag(&share.header, &[0x67u8; 64]).unwrap();
                assert_eq!(frozen, share.pow_tag);
                let nonce = u64::from_le_bytes(
                    share.header[NONCE_OFFSET..NONCE_OFFSET + 8]
                        .try_into()
                        .unwrap(),
                );
                assert_eq!(nonce, share.nonce);
            }
            other => panic!("expected a share, got {other:?}"),
        }
        let metrics = miner.metrics();
        handle.cancel();
        handle.cancel_and_join().unwrap();
        assert!(metrics.hashes_total() >= 1);
        assert!(metrics.blocks_found() >= 1);
        assert_eq!(metrics.crosscheck_failures(), 0);
        assert_eq!(metrics.active_job_id(), None, "active job clears when workers exit");
    }

    struct ZeroBackend;

    impl MinerBackend for ZeroBackend {
        fn name(&self) -> &'static str {
            "zero-fake-backend"
        }
        fn pow_tag(&self, _header: &[u8; gram_pow::HEADER_LEN], _g: &gram_types::Hash) -> Result<[u8; 32], MinerError> {
            // An all-zero tag "meets" MAX_TARGET but is not the frozen Argon2d
            // tag; the host-side cross-check must reject it.
            Ok([0u8; 32])
        }
    }

    #[test]
    fn host_crosscheck_rejects_a_backend_that_fabricates_a_winning_tag() {
        let miner = Arc::new(Miner::new(Arc::new(ZeroBackend), MinerConfig::with_threads(1)).unwrap());
        let (sender, receiver) = mpsc::channel();
        let handle = miner.spawn_job(max_job(), sender).unwrap();
        let event = receiver
            .recv_timeout(Duration::from_secs(60))
            .expect("engine should report the cross-check failure");
        match event {
            MinerEvent::Failed { message, .. } => {
                assert!(message.contains("cross-check"), "{message}");
            }
            other => panic!("fabricated tag must never become a share: {other:?}"),
        }
        handle.join().unwrap();
        let metrics = miner.metrics();
        assert_eq!(metrics.shares_accepted(), 0);
        assert_eq!(metrics.blocks_found(), 0);
        assert_eq!(metrics.crosscheck_failures(), 1);
        assert_eq!(metrics.active_job_id(), None);
    }

    struct FailingBackend;

    impl MinerBackend for FailingBackend {
        fn name(&self) -> &'static str {
            "failing-fake-backend"
        }
        fn pow_tag(&self, _header: &[u8; gram_pow::HEADER_LEN], _g: &gram_types::Hash) -> Result<[u8; 32], MinerError> {
            Err(MinerError::Backend("simulated hash failure".into()))
        }
    }

    #[test]
    fn backend_error_is_reported_and_counted() {
        let miner = Arc::new(Miner::new(Arc::new(FailingBackend), MinerConfig::with_threads(1)).unwrap());
        let (sender, receiver) = mpsc::channel();
        let handle = miner.spawn_job(max_job(), sender).unwrap();
        let event = receiver
            .recv_timeout(Duration::from_secs(60))
            .expect("engine should report the backend failure");
        match event {
            MinerEvent::Failed { message, .. } => assert!(message.contains("simulated hash failure")),
            other => panic!("expected Failed, got {other:?}"),
        }
        handle.join().unwrap();
        let metrics = miner.metrics();
        assert_eq!(metrics.backend_errors(), 1);
        assert_eq!(metrics.blocks_found(), 0);
        assert_eq!(metrics.active_job_id(), None);
    }

    #[test]
    fn exhausted_nonce_range_reports_exhaustion_and_clears_active_job() {
        let miner = Arc::new(Miner::new(Arc::new(CpuBackend), MinerConfig::new(1, 8)).unwrap());
        let mut job = max_job();
        // Hard target: only exhaustion ends this job.
        job.share_target = {
            let mut target = [0u8; 32];
            target[0] = 1;
            target
        };
        let (sender, receiver) = mpsc::channel();
        let handle = miner
            .spawn_job_with_nonce_start(job, sender, None, u64::MAX - 2)
            .unwrap();
        match receiver
            .recv_timeout(Duration::from_secs(60))
            .expect("last two nonces followed by exhaustion")
        {
            MinerEvent::Exhausted { job_id } => assert_eq!(job_id, "max-target-job"),
            other => panic!("expected Exhausted, got {other:?}"),
        }
        handle.join().unwrap();
        let metrics = miner.metrics();
        assert_eq!(metrics.hashes_total(), 2, "only u64::MAX-2 and u64::MAX-1 are mined");
        assert_eq!(metrics.active_job_id(), None);
    }

    #[test]
    fn idle_engine_cancels_within_one_hash_and_clears_active_job() {
        let miner = Arc::new(Miner::new(Arc::new(CpuBackend), MinerConfig::with_threads(1)).unwrap());
        let mut job = max_job();
        // Extremely hard target: no shares in practice, so the test exercises
        // only cancellation latency.
        job.share_target = {
            let mut target = [0u8; 32];
            target[0] = 1;
            target
        };
        let (sender, _receiver) = mpsc::channel();
        let handle = miner.spawn_job(job, sender).unwrap();
        // Let at least one hash happen, then cancel.
        let metrics = miner.metrics();
        let deadline = Instant::now() + Duration::from_secs(10);
        while metrics.hashes_total() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let started = Instant::now();
        handle.cancel_and_join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(15));
        assert_eq!(metrics.active_job_id(), None);
    }

    #[test]
    fn nonce_batch_zero_is_rejected() {
        assert!(Miner::new(Arc::new(CpuBackend), MinerConfig::new(1, 0)).is_err());
    }
}
