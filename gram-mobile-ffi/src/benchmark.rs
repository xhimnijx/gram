//! Self-contained one-real + one-dummy spend-proof benchmark.
//!
//! The fixture is reconstructed from the public circuit test pattern using
//! only `gram_circuit_v1::native` / `types` helpers: deterministic field
//! values, one sparse depth-32 Merkle path with `hash_leaf_v1`/`hash_node_v1`,
//! canonical ciphertext binding via `ct_binding_digest_v1`, a canonical
//! `StatementV1` and `WitnessV1`, and one real `prove_spend_v1` proof. It does
//! not access any test module.

use std::time::Instant;

use gram_circuit_v1::native::{
    ct_binding_digest_v1, hash_addr_v1, hash_leaf_v1, hash_node_v1, hash_nf_v1, hash_note_v1,
    hash_pool_v1, pack_bytes_v1, WitnessV1, DEPTH,
};
use gram_circuit_v1::types::{StatementV1, Val};
use gram_circuit_v1::prove_spend_v1;
use gram_wallet::value_limbs_v1;

use crate::{MobileWalletError, ProofBenchmark};

struct XorShift64(u64);

impl XorShift64 {
    fn next_byte(&mut self) -> u8 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as u8
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| self.next_byte()).collect()
    }

    fn values<const N: usize>(&mut self) -> [Val; N] {
        let bytes = self.bytes(N * 3);
        let vals = pack_bytes_v1(&bytes);
        assert_eq!(vals.len(), N);
        core::array::from_fn(|index| vals[index])
    }
}

fn value_limbs(value: u64) -> [Val; 4] {
    value_limbs_v1(value)
}

fn peak_rss_kib() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

/// Run exactly one real `prove_spend_v1` over a deterministic one-real input +
/// one zero-value dummy fixture. `elapsed_ms` covers only the proof call;
/// `proof_bytes` is the encoded `ProofV1` length and `peak_rss_kib` is Linux
/// `VmHWM` (0 when unavailable).
pub(crate) fn run_benchmark() -> Result<ProofBenchmark, MobileWalletError> {
    let mut rng = XorShift64(0x1234_5678_9abc_def0);
    let g_chain_bytes = rng.bytes(64);
    let mut g_chain = [0u8; 64];
    g_chain.copy_from_slice(&g_chain_bytes);
    let g = hash_pool_v1(&g_chain);
    let zero = value_limbs(0)[0];
    let one = value_limbs(1)[0];

    let sk: [[Val; 4]; 2] = [rng.values::<4>(), rng.values::<4>()];
    let rho_in: [[Val; 4]; 2] = [rng.values::<4>(), rng.values::<4>()];
    let rcm_in: [[Val; 4]; 2] = [rng.values::<4>(), rng.values::<4>()];
    let pk_out: [[Val; 12]; 2] = [rng.values::<12>(), rng.values::<12>()];
    let rho_out: [[Val; 4]; 2] = [rng.values::<4>(), rng.values::<4>()];
    let rcm_out: [[Val; 4]; 2] = [rng.values::<4>(), rng.values::<4>()];
    let pk_in: [[Val; 12]; 2] = core::array::from_fn(|index| hash_addr_v1(&g, &sk[index]));
    let v_in: [[Val; 4]; 2] = [value_limbs(60), value_limbs(0)];
    let v_out: [[Val; 4]; 2] = [value_limbs(40), value_limbs(13)];
    let fee: u64 = 7;
    let cm_in: [[Val; 12]; 2] = core::array::from_fn(|index| {
        hash_note_v1(&g, &v_in[index], &pk_in[index], &rho_in[index], &rcm_in[index])
    });
    let nf: [[Val; 12]; 2] =
        core::array::from_fn(|index| hash_nf_v1(&g, &sk[index], &rho_in[index]));
    let cm_out: [[Val; 12]; 2] = core::array::from_fn(|index| {
        hash_note_v1(
            &g,
            &v_out[index],
            &pk_out[index],
            &rho_out[index],
            &rcm_out[index],
        )
    });

    // Sparse depth-32 tree with exactly one real leaf at position 7. With no
    // other non-empty leaves, every sibling is the empty-subtree digest at
    // that level.
    let mut empty = [[zero; 12]; DEPTH + 1];
    empty[0] = hash_leaf_v1(&g, &[zero; 12]);
    for level in 1..=DEPTH {
        empty[level] = hash_node_v1(&g, (level - 1) as u32, &empty[level - 1], &empty[level - 1]);
    }
    let real_position: u32 = 7;
    let mut pos_bits = [[zero; DEPTH]; 2];
    let mut siblings = [[[zero; 12]; DEPTH]; 2];
    for level in 0..DEPTH {
        pos_bits[0][level] = if (real_position >> level) & 1 == 1 {
            one
        } else {
            zero
        };
        siblings[0][level] = empty[level];
    }
    let mut running = hash_leaf_v1(&g, &cm_in[0]);
    for level in 0..DEPTH {
        let (left, right) = if (real_position >> level) & 1 == 1 {
            (siblings[0][level], running)
        } else {
            (running, siblings[0][level])
        };
        running = hash_node_v1(&g, level as u32, &left, &right);
    }
    let anchor_root = running;

    let ct0_bytes = rng.bytes(gram_circuit_v1::native::CT_BYTES);
    let ct1_bytes = rng.bytes(gram_circuit_v1::native::CT_BYTES);
    let mut ct0 = [0u8; gram_circuit_v1::native::CT_BYTES];
    let mut ct1 = [0u8; gram_circuit_v1::native::CT_BYTES];
    ct0.copy_from_slice(&ct0_bytes);
    ct1.copy_from_slice(&ct1_bytes);
    let ct_binding_digest = ct_binding_digest_v1(&g, &ct0, &ct1);

    let statement = StatementV1 {
        g_pool1: g,
        anchor_root,
        nf,
        cm_out,
        fee,
        ct_binding_digest,
    };
    let witness = WitnessV1 {
        g_chain,
        sk,
        rho_in,
        rcm_in,
        pk_in,
        v_in,
        is_dummy: [zero, one],
        pos_bits,
        siblings,
        pk_out,
        rho_out,
        rcm_out,
        v_out,
        fee: value_limbs(fee),
        ct: [ct0.to_vec(), ct1.to_vec()],
    };

    let start = Instant::now();
    let proof = prove_spend_v1(&statement, &witness).map_err(|error| MobileWalletError::Internal {
        message: format!("benchmark proof failed: {error}"),
    })?;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let encoded = proof.encode();
    let proof_bytes = u64::try_from(encoded.len()).unwrap_or(u64::MAX);
    let peak_rss_kib = peak_rss_kib();
    Ok(ProofBenchmark {
        elapsed_ms,
        proof_bytes,
        peak_rss_kib,
    })
}
