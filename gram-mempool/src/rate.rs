use std::collections::BTreeMap;

use crate::MempoolError;

/// Opaque, caller-assigned quota bucket. `RateKey::anonymous()` is the shared
/// public-RPC bucket. A connection token may also be used, but it is never
/// stored in a transaction, consensus message or log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RateKey(pub u64);

impl RateKey {
    pub const fn anonymous() -> Self {
        Self(0)
    }

    pub const fn new(token: u64) -> Self {
        Self(token)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Tokens available to a new bucket.
    pub capacity: u32,
    /// Tokens replenished per explicitly supplied logical tick.
    pub refill_per_tick: u32,
    /// Hard bound on tracked buckets.
    pub max_buckets: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            capacity: 32,
            refill_per_tick: 1,
            max_buckets: 256,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Bucket {
    tokens: u64,
    last_refill: u64,
    last_seen: u64,
}

/// Deterministic token buckets driven by caller-supplied logical ticks. No wall
/// clock is read in this module, so quota behaviour is reproducible in tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimiter {
    config: RateLimitConfig,
    buckets: BTreeMap<u64, Bucket>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            buckets: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    pub fn tracked_sources(&self) -> usize {
        self.buckets.len()
    }

    /// Consumes one token. A rejected request still consumes a token when the
    /// bucket had none left; this keeps failed structural admissions bounded.
    pub fn consume(&mut self, key: RateKey, now: u64) -> Result<(), MempoolError> {
        let rate = self.config.clone();
        if rate.capacity == 0 || rate.max_buckets == 0 {
            return Err(MempoolError::RateLimited);
        }
        if let Some(bucket) = self.buckets.get_mut(&key.0) {
            let elapsed = now.saturating_sub(bucket.last_refill);
            let added = elapsed.saturating_mul(rate.refill_per_tick as u64);
            bucket.tokens = bucket
                .tokens
                .saturating_add(added)
                .min(rate.capacity as u64);
            if now > bucket.last_refill {
                bucket.last_refill = now;
            }
            bucket.last_seen = now;
            if bucket.tokens == 0 {
                return Err(MempoolError::RateLimited);
            }
            bucket.tokens -= 1;
            return Ok(());
        }

        if self.buckets.len() >= rate.max_buckets {
            // Evict the least recently used bucket; BTreeMap key order is a
            // deterministic tie-breaker.
            let oldest = self
                .buckets
                .iter()
                .min_by_key(|(key, bucket)| (bucket.last_seen, **key))
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.buckets.remove(&oldest);
            } else {
                return Err(MempoolError::RateLimited);
            }
        }
        self.buckets.insert(
            key.0,
            Bucket {
                tokens: (rate.capacity - 1) as u64,
                last_refill: now,
                last_seen: now,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_exhaustion_refill_and_source_isolation() {
        let mut limiter = RateLimiter::new(RateLimitConfig {
            capacity: 2,
            refill_per_tick: 1,
            max_buckets: 4,
        });
        limiter.consume(RateKey::anonymous(), 0).unwrap();
        limiter.consume(RateKey::anonymous(), 0).unwrap();
        assert_eq!(
            limiter.consume(RateKey::anonymous(), 0),
            Err(MempoolError::RateLimited)
        );
        limiter.consume(RateKey::new(7), 0).unwrap();
        limiter.consume(RateKey::anonymous(), 1).unwrap();
        assert_eq!(
            limiter.consume(RateKey::anonymous(), 1),
            Err(MempoolError::RateLimited)
        );
        limiter.consume(RateKey::anonymous(), 2).unwrap();
        assert_eq!(limiter.tracked_sources(), 2);
    }

    #[test]
    fn bucket_count_is_bounded_and_deterministic() {
        let mut limiter = RateLimiter::new(RateLimitConfig {
            capacity: 1,
            refill_per_tick: 1,
            max_buckets: 2,
        });
        limiter.consume(RateKey::new(1), 0).unwrap();
        limiter.consume(RateKey::new(2), 1).unwrap();
        limiter.consume(RateKey::new(3), 2).unwrap();
        assert_eq!(limiter.tracked_sources(), 2);
        assert!(!limiter.buckets.contains_key(&1));
        assert!(limiter.buckets.contains_key(&2));
        assert!(limiter.buckets.contains_key(&3));
    }
}
