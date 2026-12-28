//! Payout addresses and coinbase output planning.
//!
//! Solo payout destinations are validated with the frozen V1-4 wallet address
//! codec (`gram1` mainnet, `tgram1` testnet, `rgram1` regtest): HRP, payload
//! length, checksum and the ML-KEM-1024 encapsulation key are all checked by
//! [`gram_wallet::address::decode_address_v1`]. Only the public spend key
//! `pk` is used to build a public `pool_v1` coinbase output.
//!
//! A coinbase output also needs public `rho` / `rcm` openings. They are
//! derived deterministically from `(g_pool1, height, output index, pk)` with
//! the domain-separated `gram/v1/miner/coinbase-opening` hash and reduced to
//! canonical KoalaBear words. Because the coinbase outputs are public, the
//! wallet can recover these openings from the chain; no miner secret is
//! involved.

use gram_pow::{
    encode_digest_v1, CoinbaseOutputV1, DigestV1, DIGEST_V1_BYTES, KOALA_BEAR_MODULUS,
    COINBASE_V1_MAX_OUTPUTS,
};
use gram_types::hash_tagged;
use gram_wallet::address::{decode_address_v1, NetworkId};

use crate::error::MinerError;

/// Domain tag for deterministic public coinbase openings chosen by this miner.
pub const COINBASE_OPENING_DOMAIN: &str = "gram/v1/miner/coinbase-opening";

/// A payout destination decoded from a V1 address (`gram1`/`tgram1`/`rgram1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutAddress {
    text: String,
    network: NetworkId,
    pk: DigestV1,
}

impl PayoutAddress {
    /// Validate and decode `text` with the frozen wallet address codec.
    ///
    /// Rejects wrong HRPs, mixed case, bad checksums, non-canonical digest
    /// words and invalid ML-KEM encapsulation keys.
    pub fn parse(text: &str) -> Result<Self, MinerError> {
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed != text {
            return Err(MinerError::payout(
                "payout address must be a non-empty address without surrounding whitespace",
            ));
        }
        let decoded = decode_address_v1(trimmed)
            .map_err(|_| MinerError::payout("invalid payout address (HRP, checksum or ML-KEM key)"))?;
        Ok(Self {
            text: trimmed.to_string(),
            network: decoded.network,
            pk: decoded.pk,
        })
    }

    /// Network implied by the HRP (`gram1` mainnet, `tgram1` testnet,
    /// `rgram1` regtest).
    pub fn network(&self) -> NetworkId {
        self.network
    }

    /// Human-readable HRP of this address.
    pub fn hrp(&self) -> &'static str {
        self.network.hrp()
    }

    /// Public spend key digest `pk` (canonical 12-word digest).
    pub fn pk(&self) -> &DigestV1 {
        &self.pk
    }

    /// The normalized address text as supplied.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// One coinbase payout: a validated address plus an optional explicit value
/// in atoms (`1 GRAM = 100,000,000 atoms`).
///
/// `value_atoms == None` means "auto": the remaining reward is split evenly
/// among all auto payouts (the first auto payout receives the remainder).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutSpec {
    /// Validated destination.
    pub address: PayoutAddress,
    /// Explicit value in atoms, or `None` for automatic splitting.
    pub value_atoms: Option<u64>,
}

impl PayoutSpec {
    /// Parse `ADDRESS` or `ADDRESS:VALUE_ATOMS` (VALUE is decimal atoms).
    pub fn parse(text: &str) -> Result<Self, MinerError> {
        let (address_part, value_part) = match text.split_once(':') {
            Some((address, value)) => (address, Some(value)),
            None => (text, None),
        };
        let address = PayoutAddress::parse(address_part)?;
        let value_atoms = match value_part {
            None => None,
            Some(value) => {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(MinerError::payout(
                        "payout value must be a decimal atom amount",
                    ));
                }
                let atoms: u64 = value
                    .parse()
                    .map_err(|_| MinerError::payout("payout value does not fit in u64"))?;
                if atoms == 0 {
                    return Err(MinerError::payout("payout value must be at least 1 atom"));
                }
                Some(atoms)
            }
        };
        Ok(Self {
            address,
            value_atoms,
        })
    }
}

/// Split `budget_atoms` between explicit and automatic payouts.
///
/// * Explicit values are used verbatim.
/// * If there are no automatic payouts the total may be below the budget
///   (under-minting is valid in `pool_v1`).
/// * Automatic payouts share `budget - explicit total` evenly; the first
///   automatic payout gets the remainder. Every output must receive >= 1 atom.
/// * A zero budget, an explicit value above the budget, or too little budget
///   left for the automatic outputs is an error.
pub fn plan_payout_values(
    specs: &[PayoutSpec],
    budget_atoms: u64,
) -> Result<Vec<u64>, MinerError> {
    if specs.is_empty() || specs.len() > COINBASE_V1_MAX_OUTPUTS {
        return Err(MinerError::payout(format!(
            "payout count must be 1..={COINBASE_V1_MAX_OUTPUTS}"
        )));
    }
    if budget_atoms == 0 {
        return Err(MinerError::payout("payout budget is zero"));
    }
    let mut values = Vec::with_capacity(specs.len());
    let mut fixed_total = 0u64;
    let mut auto_indices = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        match spec.value_atoms {
            Some(value) => {
                if value == 0 {
                    return Err(MinerError::payout("payout value must be at least 1 atom"));
                }
                fixed_total = fixed_total
                    .checked_add(value)
                    .ok_or_else(|| MinerError::payout("explicit payout values overflow u64"))?;
                values.push(value);
            }
            None => {
                auto_indices.push(index);
                values.push(0);
            }
        }
    }
    if fixed_total > budget_atoms {
        return Err(MinerError::payout(format!(
            "explicit payouts total {fixed_total} atoms, above the available {budget_atoms}"
        )));
    }
    if auto_indices.is_empty() {
        return Ok(values);
    }
    let remaining = budget_atoms - fixed_total;
    let count = auto_indices.len() as u64;
    if remaining < count {
        return Err(MinerError::payout(format!(
            "{remaining} atoms cannot fund {count} automatic payouts with at least 1 atom each"
        )));
    }
    let base = remaining / count;
    let remainder = remaining % count;
    for (position, &index) in auto_indices.iter().enumerate() {
        values[index] = base + if position == 0 { remainder } else { 0 };
    }
    Ok(values)
}

/// Build the public coinbase outputs for one block.
///
/// `reward_budget_atoms` is normally `subsidy_atoms(height)` plus any claimed
/// fees. The returned outputs are ready for `getblocktemplate` and are valid
/// `pool_v1` coinbase outputs (canonical words, positive values, distinct
/// `(rho, rcm)` per output index). The function does not itself call the RPC;
/// [`crate::solo`] uses it both for the initial template and, when fees are
/// present, for the fee-inclusive second template.
pub fn coinbase_outputs_v1(
    specs: &[PayoutSpec],
    g_pool1: &DigestV1,
    height: u64,
    reward_budget_atoms: u64,
) -> Result<Vec<CoinbaseOutputV1>, MinerError> {
    let values = plan_payout_values(specs, reward_budget_atoms)?;
    let g_bytes = encode_digest_v1(g_pool1).map_err(|_| MinerError::payout("invalid g_pool1"))?;
    let height_bytes = height.to_le_bytes();
    let mut outputs = Vec::with_capacity(specs.len());
    for (index, (spec, value)) in specs.iter().zip(values).enumerate() {
        let pk_bytes = encode_digest_v1(spec.address.pk())
            .map_err(|_| MinerError::payout("non-canonical payout pk"))?;
        let index_bytes = (index as u32).to_le_bytes();
        let digest = hash_tagged(
            COINBASE_OPENING_DOMAIN,
            &[&g_bytes, &height_bytes, &index_bytes, &pk_bytes],
        );
        let mut rho = [0u32; 4];
        let mut rcm = [0u32; 4];
        for word in 0..4 {
            rho[word] = u32::from_le_bytes(
                digest[word * 4..word * 4 + 4].try_into().expect("four bytes"),
            ) % KOALA_BEAR_MODULUS;
            rcm[word] = u32::from_le_bytes(
                digest[16 + word * 4..16 + word * 4 + 4]
                    .try_into()
                    .expect("four bytes"),
            ) % KOALA_BEAR_MODULUS;
        }
        // rho and rcm must not be equal for a new note opening; the hash is
        // overwhelmingly unlikely to collide, but be deterministic and safe.
        if rho == rcm {
            rho[0] = (rho[0] + 1) % KOALA_BEAR_MODULUS;
        }
        outputs.push(CoinbaseOutputV1 {
            value,
            pk: *spec.address.pk(),
            rho,
            rcm,
        });
    }
    Ok(outputs)
}

/// Total atoms allocated by `specs` for `budget_atoms` (after planning).
pub fn planned_total_atoms(specs: &[PayoutSpec], budget_atoms: u64) -> Result<u64, MinerError> {
    let values = plan_payout_values(specs, budget_atoms)?;
    let mut total = 0u64;
    for value in values {
        total = total
            .checked_add(value)
            .ok_or_else(|| MinerError::payout("payout total overflow"))?;
    }
    Ok(total)
}

/// Size of the digest payload used by `gram-types::hash_tagged` results.
const _: () = assert!(DIGEST_V1_BYTES == 48);

#[cfg(test)]
mod tests {
    use super::*;
    use gram_pow::{
        encode_digest_v1, hash_pool_v1, validate_coinbase, CoinbaseV1, COINBASE_V1_VERSION,
    };
    use gram_wallet::address::{encode_address_v1, AddressV1};
    use gram_wallet::WalletKeys;

    fn chain() -> [u8; 64] {
        [0x67u8; 64]
    }

    fn address(network: NetworkId) -> String {
        let keys = WalletKeys::from_seed(chain(), &[7u8; 32], 0).expect("wallet keys");
        let address = AddressV1 {
            network,
            pk: keys.pk,
            ek: keys.kem.encapsulation_key,
        };
        encode_address_v1(&address).expect("encode address")
    }

    #[test]
    fn parses_all_three_address_prefixes_and_rejects_tampering() {
        for network in [NetworkId::Mainnet, NetworkId::Testnet, NetworkId::Regtest] {
            let text = address(network);
            let parsed = PayoutAddress::parse(&text).unwrap();
            assert_eq!(parsed.network(), network);
            assert_eq!(parsed.hrp(), network.hrp());
            assert_eq!(parsed.as_str(), text);
            let spec = PayoutSpec::parse(&format!("{text}:1234")).unwrap();
            assert_eq!(spec.value_atoms, Some(1234));
            let auto = PayoutSpec::parse(&text).unwrap();
            assert_eq!(auto.value_atoms, None);
        }
        let text = address(NetworkId::Mainnet);
        assert!(PayoutAddress::parse(&format!("{}q", &text)).is_err());
        let mut tampered = text.clone().into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'q' { b'p' } else { b'q' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(PayoutAddress::parse(&tampered).is_err());
        assert!(PayoutAddress::parse(&text.to_ascii_uppercase()).is_err());
        assert!(PayoutAddress::parse("bc1qnotagramaddress").is_err());
        assert!(PayoutAddress::parse("").is_err());
    }

    #[test]
    fn payout_value_planning_is_exact_and_bounded() {
        let text = address(NetworkId::Regtest);
        let auto = PayoutSpec::parse(&text).unwrap();
        let explicit = PayoutSpec::parse(&format!("{text}:500")).unwrap();

        assert_eq!(plan_payout_values(&[auto.clone()], 1000).unwrap(), vec![1000]);
        assert_eq!(
            plan_payout_values(&[auto.clone(), auto.clone()], 10).unwrap(),
            vec![5, 5]
        );
        // The remainder goes to the first automatic payout.
        assert_eq!(
            plan_payout_values(&[auto.clone(), auto.clone()], 11).unwrap(),
            vec![6, 5]
        );
        assert_eq!(
            plan_payout_values(&[explicit.clone(), auto.clone(), auto.clone()], 1001).unwrap(),
            vec![500, 251, 250]
        );
        assert_eq!(
            plan_payout_values(&[explicit.clone(), auto.clone()], 501).unwrap(),
            vec![500, 1]
        );
        assert_eq!(
            plan_payout_values(&[explicit.clone()], 600).unwrap(),
            vec![500]
        );

        // Not enough budget for all outputs / explicit values.
        assert!(plan_payout_values(&[explicit.clone(), auto.clone()], 500).is_err());
        assert!(plan_payout_values(&[explicit.clone()], 499).is_err());
        assert!(plan_payout_values(&[auto.clone()], 0).is_err());
        assert!(plan_payout_values(&[], 100).is_err());
        assert!(plan_payout_values(&vec![auto.clone(); COINBASE_V1_MAX_OUTPUTS + 1], 100_000).is_err());
        let zero = PayoutSpec {
            address: auto.address.clone(),
            value_atoms: Some(0),
        };
        assert!(plan_payout_values(&[zero], 100).is_err());
        assert_eq!(planned_total_atoms(&[auto.clone(), auto.clone()], 11).unwrap(), 11);
    }

    #[test]
    fn coinbase_outputs_are_deterministic_canonical_and_valid() {
        let g_chain = chain();
        let g_pool1 = hash_pool_v1(&g_chain);
        let text = address(NetworkId::Testnet);
        let auto = PayoutSpec::parse(&text).unwrap();
        let explicit = PayoutSpec::parse(&format!("{text}:123")).unwrap();
        let specs = vec![auto.clone(), explicit];
        let height = 10u64;
        let budget = gram_pow::subsidy_atoms(height);
        let outputs = coinbase_outputs_v1(&specs, &g_pool1, height, budget).unwrap();
        let outputs_again = coinbase_outputs_v1(&specs, &g_pool1, height, budget).unwrap();
        assert_eq!(outputs, outputs_again);
        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[0].value, budget - 123);
        assert_eq!(outputs[1].value, 123);
        assert_eq!(outputs[0].pk, *auto.address.pk());
        for output in &outputs {
            assert!(output.rho.iter().all(|&word| word < KOALA_BEAR_MODULUS));
            assert!(output.rcm.iter().all(|&word| word < KOALA_BEAR_MODULUS));
            assert_ne!(output.rho, output.rcm);
        }
        // Different index / height produce different openings.
        let other_height = coinbase_outputs_v1(&specs, &g_pool1, height + 1, budget).unwrap();
        assert_ne!(other_height[0].rho, outputs[0].rho);
        assert_ne!(other_height[0].rcm, outputs[0].rcm);

        let coinbase = CoinbaseV1 {
            version: COINBASE_V1_VERSION,
            height,
            subsidy: budget,
            fees_total: 0,
            outputs: outputs.clone(),
        };
        let minted = validate_coinbase(&coinbase, &g_pool1, height, 0).unwrap();
        assert_eq!(minted, budget);
        // The encoded g_pool1 helper is exercised, and a 48-byte digest
        // payload is what feeds the domain-separated opening hash.
        assert_eq!(encode_digest_v1(&g_pool1).unwrap().len(), 48);
    }
}
