//! Phase V1-4 deterministic fee tiers and note selection (pure planning).

use gram_pow::DigestV1;

pub const FEE_STANDARD_V1: u64 = 10_000;
pub const FEE_PRIORITY_V1: u64 = 20_000;
pub const FEE_URGENT_V1: u64 = 50_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeTier {
    Standard,
    Priority,
    Urgent,
}

impl FeeTier {
    pub fn fee(self) -> u64 {
        match self {
            Self::Standard => FEE_STANDARD_V1,
            Self::Priority => FEE_PRIORITY_V1,
            Self::Urgent => FEE_URGENT_V1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinCandidateV1 {
    pub id: DigestV1,
    pub value: u64,
    pub spendable: bool,
    pub locked: bool,
}

impl CoinCandidateV1 {
    pub fn eligible(&self) -> bool {
        self.spendable && !self.locked && self.value > 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentedBalanceV1 {
    pub max_two_note_spendable: u64,
    pub total_spendable: u64,
    pub fee: u64,
    pub recommended_consolidations: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoinSelectionV1 {
    ExactOne { id: DigestV1, value: u64, excess: u64 },
    BestTwo {
        ids: [DigestV1; 2],
        values: [u64; 2],
        excess: u64,
    },
    Fragmented(FragmentedBalanceV1),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationPlanV1 {
    pub inputs: [CoinCandidateV1; 2],
    pub fee: u64,
    pub output_value: u64,
}

pub fn select_coins_v1(
    coins: &[CoinCandidateV1],
    target: u64,
    tier: FeeTier,
) -> Result<CoinSelectionV1, crate::WalletError> {
    let fee = tier.fee();
    let required = target.checked_add(fee).ok_or(crate::WalletError::InvalidMemo)?;
    let mut eligible: Vec<&CoinCandidateV1> = coins.iter().filter(|coin| coin.eligible()).collect();
    eligible.sort_by(|a, b| a.value.cmp(&b.value).then(a.id.cmp(&b.id)));

    // Exact single first, then smallest single covering target+fee.
    if let Some(exact) = eligible.iter().find(|coin| coin.value == required) {
        return Ok(CoinSelectionV1::ExactOne {
            id: exact.id,
            value: exact.value,
            excess: 0,
        });
    }
    if let Some(single) = eligible.iter().find(|coin| coin.value >= required) {
        return Ok(CoinSelectionV1::ExactOne {
            id: single.id,
            value: single.value,
            excess: single.value - required,
        });
    }
    // Best two: minimum excess, deterministic by sorted (value,id) order.
    let mut best: Option<(&CoinCandidateV1, &CoinCandidateV1)> = None;
    for left in 0..eligible.len() {
        for right in (left + 1)..eligible.len() {
            let (a, b) = (eligible[left], eligible[right]);
            let Some(sum) = a.value.checked_add(b.value) else {
                continue;
            };
            if sum < required {
                continue;
            }
            let better = match best {
                None => true,
                Some((x, y)) => {
                    let best_sum = x.value.checked_add(y.value).unwrap_or(u64::MAX);
                    sum < best_sum || (sum == best_sum && (a.id, b.id) < (x.id, y.id))
                }
            };
            if better {
                best = Some((a, b));
            }
        }
    }
    if let Some((a, b)) = best {
        let sum = a
            .value
            .checked_add(b.value)
            .ok_or(crate::WalletError::InvalidMemo)?;
        return Ok(CoinSelectionV1::BestTwo {
            ids: [a.id, b.id],
            values: [a.value, b.value],
            excess: sum - required,
        });
    }
    let total: u128 = eligible.iter().map(|coin| coin.value as u128).sum();
    let total_spendable = total.min(u64::MAX as u128) as u64;
    let max_two = eligible
        .iter()
        .rev()
        .take(2)
        .try_fold(0u64, |sum, coin| sum.checked_add(coin.value))
        .unwrap_or(u64::MAX);
    let recommended = if total_spendable == 0 || max_two == 0 {
        0
    } else {
        total_spendable.saturating_add(max_two - 1) / max_two
    };
    Ok(CoinSelectionV1::Fragmented(FragmentedBalanceV1 {
        max_two_note_spendable: max_two,
        total_spendable,
        fee,
        recommended_consolidations: recommended,
    }))
}

/// Pair the two smallest eligible notes repeatedly. A pair is only planned
/// when `sum > fee`, producing `sum - fee` back to self.
pub fn consolidation_plan_v1(
    coins: &[CoinCandidateV1],
    tier: FeeTier,
    max_txs: usize,
) -> Vec<ConsolidationPlanV1> {
    let fee = tier.fee();
    let mut eligible: Vec<CoinCandidateV1> = coins.iter().filter(|coin| coin.eligible()).cloned().collect();
    eligible.sort_by(|a, b| a.value.cmp(&b.value).then(a.id.cmp(&b.id)));
    let mut plans = Vec::new();
    while plans.len() < max_txs && eligible.len() >= 2 {
        let mut found = None;
        for left in 0..eligible.len() {
            for right in (left + 1)..eligible.len() {
                if let Some(sum) = eligible[left].value.checked_add(eligible[right].value) {
                    if sum > fee {
                        found = Some((left, right, sum));
                        break;
                    }
                }
            }
            if found.is_some() {
                break;
            }
        }
        let Some((left, right, sum)) = found else { break };
        let second = eligible.remove(right);
        let first = eligible.remove(left);
        plans.push(ConsolidationPlanV1 {
            inputs: [first, second],
            fee,
            output_value: sum - fee,
        });
    }
    plans
}

/// Alias matching the V1-4 API name. Returns unsigned plans; the caller builds
/// and proves the self-transfer with the wallet/prover.
pub fn build_consolidation_tx(
    coins: &[CoinCandidateV1],
    tier: FeeTier,
    max_txs: usize,
) -> Vec<ConsolidationPlanV1> {
    consolidation_plan_v1(coins, tier, max_txs)
}
