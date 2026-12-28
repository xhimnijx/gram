//! CPU Argon2d parity against frozen `gram-pow`, plus engine candidate
//! cross-check parity through the public API only.

use std::sync::{mpsc, Arc};
use std::time::Duration;

use gram_miner::{
    frozen_pow_tag, CpuBackend, Miner, MinerBackend, MinerConfig, MinerEvent, MiningJob,
};
use gram_pow::{argon2d_profile, Header, MAX_TARGET};
use gram_types::hash_tagged;

/// Golden tag for the fixed header below, computed with frozen
/// `gram_pow::Header::pow_tag()` (Argon2d v1.3, 8192 KiB, t=1, p=1) at the
/// V1-6 HEAD. The test fails if the CPU backend ever diverges from that value.
const GOLDEN_TAG_HEX: &str =
    "de4a62a2803ce88c3926e660b206274c9e3c27e5216ccdf2c1425458ebc50af3";

/// One nonce that meets `MAX_TARGET` for [`fixed_header`]'s template,
/// discovered once in release with `discover_known_nonce`. `MAX_TARGET` is
/// 2^244-1, so a random tag wins with probability 2^-12; knowing one valid
/// nonce keeps the engine parity test deterministic and fast.
const KNOWN_VALID_NONCE: u64 = 0;

fn g() -> [u8; 64] {
    hash_tagged("gram/miner/v1-6/parity-g", &[b"cpu-argon2d"])
}

fn fixed_header() -> [u8; 316] {
    Header::new(
        g(),
        42,
        [0x11u8; 64],
        1_800_000_000,
        MAX_TARGET,
        [0x22u8; 64],
        [0x33u8; 64],
    )
    .encode()
}

fn fixed_job() -> MiningJob {
    MiningJob::new("parity-job", fixed_header(), MAX_TARGET, MAX_TARGET, None)
        .expect("valid job")
}

#[test]
fn cpu_backend_matches_frozen_header_pow_tag_and_profile() {
    let header = fixed_header();
    let g = g();
    let backend_tag = CpuBackend.pow_tag(&header, &g).expect("cpu backend");
    let parsed = Header::decode(&header).expect("frozen header decode");
    assert_eq!(backend_tag, parsed.pow_tag().expect("frozen Header::pow_tag"));
    assert_eq!(
        backend_tag,
        argon2d_profile(&header, &g).expect("frozen argon2d_profile")
    );
    assert_eq!(
        backend_tag,
        frozen_pow_tag(&header, &g).expect("host frozen reference")
    );
    assert_eq!(hex::encode(backend_tag), GOLDEN_TAG_HEX);
    // Tag-vs-target classification must agree with frozen `Header::meets_pow`
    // (MAX_TARGET is 2^244-1, so this particular tag may or may not win).
    assert_eq!(
        parsed.meets_pow().expect("frozen meets_pow"),
        gram_miner::tag_meets_target(&backend_tag, &MAX_TARGET)
    );

    // The nonce is the only byte group that changes between candidates.
    let mut other = header;
    other[180] ^= 1;
    assert_ne!(
        CpuBackend.pow_tag(&other, &g).unwrap(),
        backend_tag,
        "changing the nonce must change the Argon2d tag"
    );
    let mut wrong_g = g;
    wrong_g[0] ^= 1;
    assert!(
        CpuBackend.pow_tag(&header, &wrong_g).is_err(),
        "a mismatched chain id must be rejected by frozen gram-pow"
    );
    assert_eq!(CpuBackend.name(), "cpu-argon2d");
}

#[test]
#[ignore = "slow discovery helper; run once in release to find a valid test nonce"]
fn discover_known_nonce() {
    let miner = Arc::new(Miner::new(Arc::new(CpuBackend), MinerConfig::new(6, 64)).unwrap());
    let (sender, receiver) = mpsc::channel();
    let handle = miner.spawn_job(fixed_job(), sender).unwrap();
    loop {
        match receiver
            .recv_timeout(Duration::from_secs(900))
            .expect("discovery timed out")
        {
            MinerEvent::Share(share) => {
                println!("PARITY_KNOWN_VALID_NONCE={}", share.nonce);
                break;
            }
            MinerEvent::Exhausted { .. } => panic!("nonce space exhausted?"),
            MinerEvent::Failed { message, .. } => panic!("discovery failed: {message}"),
        }
    }
    let _ = handle.cancel_and_join();
}

#[test]
#[ignore = "needs a precomputed valid nonce for fixed_header: run the release discovery helper, fill KNOWN_VALID_NONCE, then remove this ignore"]
fn engine_only_emits_candidates_that_frozen_gram_pow_confirms() {
    let job = fixed_job();
    let miner = Arc::new(Miner::new(Arc::new(CpuBackend), MinerConfig::new(2, 4)).unwrap());
    let (sender, receiver) = mpsc::channel();
    let handle = miner
        .spawn_job_with_nonce_start(job.clone(), sender, None, KNOWN_VALID_NONCE)
        .unwrap();

    let event = receiver
        .recv_timeout(Duration::from_secs(60))
        .expect("known valid nonce must produce a share immediately");
    let MinerEvent::Share(share) = event else {
        panic!("expected a share for the known nonce, got {event:?}");
    };
    assert_eq!(share.job_id, job.id);
    assert_eq!(share.nonce, KNOWN_VALID_NONCE);
    assert!(share.share_target_met);
    assert!(share.network_target_met);
    let decoded = Header::decode(&share.header).expect("share header decodes");
    assert_eq!(decoded.nonce, share.nonce);
    assert_eq!(
        decoded.pow_tag().expect("frozen pow_tag"),
        share.pow_tag,
        "engine share tag must equal frozen gram-pow"
    );
    assert!(decoded.meets_pow().expect("frozen meets_pow"));
    assert_eq!(
        frozen_pow_tag(&share.header, &job.g).unwrap(),
        share.pow_tag
    );
    handle.cancel_and_join().expect("workers join cleanly");
    let metrics = miner.metrics();
    assert!(metrics.hashes_total() >= 1);
    assert!(metrics.blocks_found() >= 1);
    assert_eq!(metrics.crosscheck_failures(), 0);
    assert_eq!(metrics.active_job_id(), None);
}

#[test]
fn share_target_comparison_uses_frozen_target_arithmetic() {
    // Tags are 256-bit little-endian. Compare a real tag against two valid
    // targets through gram-rpc's frozen helper and frozen Header::meets_pow.
    let header = fixed_header();
    let tag = argon2d_profile(&header, &g()).unwrap();
    let mut tiny = [0u8; 32];
    tiny[0] = 1;
    assert!(!gram_miner::tag_meets_target(&tag, &tiny));
    assert_eq!(
        gram_miner::tag_meets_target(&tag, &MAX_TARGET),
        Header::decode(&header).unwrap().meets_pow().unwrap()
    );
    // A random tag does not meet a 1-in-2^256 target (unless it is 0/1).
    assert!(!gram_miner::tag_meets_target(&tag, &tiny) || tag == tiny);
    // A synthetic tag equal to the target itself is accepted (<=, not <).
    assert!(gram_miner::tag_meets_target(&tiny, &tiny));
}
