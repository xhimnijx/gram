//! Peer quality (score/ban), address caching and connection diversity policy.
//!
//! A subnet group is IPv4 `/16` or IPv6 `/48`; IPv4-mapped IPv6 addresses use
//! their IPv4 group so they cannot bypass diversity. Outbound selection allows
//! at most two outbound peers per group and therefore aims for multiple groups;
//! inbound admission caps a group at eight and can evict the highest-scored
//! (worst) inbound peer in that group, newest on a tie, protecting honest
//! peers. All score decay, ban expiry and cache staleness
//! use the injected [`Clock`].

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::message::NetAddr;
use crate::{Clock, PeerId};

/// How much block history this node serves. `Archive` keeps/serves full blocks
/// for every validated height; `Pruned` delegates availability to the host
/// (`block_by_id` returns None below the pruning horizon); `Proofs` never
/// serves full block bodies over P2P.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PruneMode {
    Archive,
    Pruned,
    Proofs,
}

impl PruneMode {
    pub fn serves_full_blocks(self) -> bool {
        !matches!(self, Self::Proofs)
    }
}

pub const MAX_BANS: usize = 4_096;
pub const MAX_ADDR_CACHE: usize = 1_024;
/// Score at which a peer is banned.
pub const PEER_MAX_SCORE: i64 = 100;
/// 24 hours.
pub const PEER_BAN_SECONDS: u64 = 86_400;
/// One point of clean-time decay per minute.
pub const PEER_DECAY_MS: u64 = 60_000;
pub const DEFAULT_ADDR_TTL_MS: u64 = 3 * 60 * 60 * 1_000;
pub const DEFAULT_ADDR_FAILURE_COOLDOWN_MS: u64 = 10 * 60 * 1_000;
pub const MAX_OUTBOUND_PER_GROUP: usize = 2;
pub const MAX_INBOUND_PER_GROUP: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NetGroup {
    V4([u8; 2]),
    V6([u8; 6]),
}

impl NetGroup {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4([ip.octets()[0], ip.octets()[1]]),
            IpAddr::V6(ip) => {
                if let Some(mapped) = ip.to_ipv4_mapped() {
                    let octets = mapped.octets();
                    Self::V4([octets[0], octets[1]])
                } else {
                    let octets = ip.octets();
                    Self::V6([
                        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5],
                    ])
                }
            }
        }
    }

    pub fn from_socket(addr: SocketAddr) -> Self {
        Self::from_ip(addr.ip())
    }
}

/// True for addresses that must never be accepted from GetAddr/Addr seed
/// gossip or used as automatically dialed outbound candidates. Loopback,
/// private, link-local, documentation, benchmark, multicast, unspecified and
/// reserved ranges are excluded. SOCKS tunnel endpoints are configured
/// explicitly and are not subject to this filter.
pub fn is_bogon(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_bogon_v4(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_bogon_v4(mapped);
            }
            is_bogon_v6(ip)
        }
    }
}

fn is_bogon_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let first = o[0];
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || first == 0
        || (first == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 shared
        || (first == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF
        || (first == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (first == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
        || (first == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (first == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || first >= 240
        || (first == 192 && o[1] == 0 && o[2] == 2)
        || (first == 198 && o[1] == 51 && o[2] == 100)
}

fn is_bogon_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
        || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        || (s[0] & 0xffc0) == 0xfec0 // site-local fec0::/10 (deprecated)
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation 2001:db8::/32
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard 100::/64
        || (s[0] == 0x2001 && s[1] == 0x0002) // benchmarking 2001:2::/48
}

/// One address-cache entry. `last_failure_ms == 0` means never failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrEntry {
    pub addr: NetAddr,
    pub last_seen_ms: u64,
    pub last_failure_ms: u64,
    pub failures: u32,
}

impl AddrEntry {
    pub fn socket_addr(&self) -> SocketAddr {
        self.addr.to_socket()
    }
}

/// Bounded LRU address cache for GetAddr/Addr. Bogon/stale entries are never
/// served; failures trigger a cooldown before a seed may be retried.
#[derive(Clone, Debug)]
pub struct AddrCache {
    entries: HashMap<SocketAddr, AddrEntry>,
    order: VecDeque<SocketAddr>,
    max_entries: usize,
    ttl_ms: u64,
    failure_cooldown_ms: u64,
}

impl Default for AddrCache {
    fn default() -> Self {
        Self::new(MAX_ADDR_CACHE)
    }
}

impl AddrCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
            ttl_ms: DEFAULT_ADDR_TTL_MS,
            failure_cooldown_ms: DEFAULT_ADDR_FAILURE_COOLDOWN_MS,
        }
    }

    pub fn with_ttl(mut self, ttl_ms: u64, failure_cooldown_ms: u64) -> Self {
        self.ttl_ms = ttl_ms;
        self.failure_cooldown_ms = failure_cooldown_ms;
        self
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn touch(&mut self, addr: SocketAddr) {
        if let Some(pos) = self.order.iter().position(|item| *item == addr) {
            let _ = self.order.remove(pos);
        }
        self.order.push_back(addr);
        while self.order.len() > self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }

    /// Add one explicitly supplied/gossiped address. Returns false for bogon,
    /// zero-port, or otherwise unusable addresses.
    pub fn add(&mut self, addr: SocketAddr, now_ms: u64) -> bool {
        if addr.port() == 0 || is_bogon(addr.ip()) {
            return false;
        }
        let net = NetAddr::from_socket(addr);
        match self.entries.get_mut(&addr) {
            Some(existing) => {
                existing.last_seen_ms = now_ms;
                existing.addr = net;
            }
            None => {
                self.entries.insert(
                    addr,
                    AddrEntry {
                        addr: net,
                        last_seen_ms: now_ms,
                        last_failure_ms: 0,
                        failures: 0,
                    },
                );
            }
        }
        self.touch(addr);
        true
    }

    /// Ingest an Addr message list (bounded by the message grammar), ignoring
    /// bogons/stale failures. Returns how many usable entries were accepted.
    pub fn ingest(&mut self, addresses: &[NetAddr], now_ms: u64) -> usize {
        let mut accepted = 0usize;
        for addr in addresses.iter().take(crate::MAX_ADDR_PER_MESSAGE) {
            let socket = addr.to_socket();
            if self.add(socket, now_ms) {
                accepted += 1;
            }
        }
        accepted
    }

    pub fn mark_failure(&mut self, addr: SocketAddr, now_ms: u64) {
        if let Some(entry) = self.entries.get_mut(&addr) {
            entry.last_failure_ms = now_ms;
            entry.failures = entry.failures.saturating_add(1);
        }
    }

    pub fn mark_seen(&mut self, addr: SocketAddr, now_ms: u64) {
        if let Some(entry) = self.entries.get_mut(&addr) {
            entry.last_seen_ms = now_ms;
        }
        if self.entries.contains_key(&addr) {
            self.touch(addr);
        }
    }

    pub fn remove(&mut self, addr: &SocketAddr) -> bool {
        let existed = self.entries.remove(addr).is_some();
        if existed {
            if let Some(pos) = self.order.iter().position(|item| item == addr) {
                self.order.remove(pos);
            }
        }
        existed
    }

    fn fresh(&self, entry: &AddrEntry, now_ms: u64) -> bool {
        let seen_fresh = now_ms.saturating_sub(entry.last_seen_ms) <= self.ttl_ms;
        let failure_ready = entry.last_failure_ms == 0
            || now_ms.saturating_sub(entry.last_failure_ms) >= self.failure_cooldown_ms;
        seen_fresh && failure_ready
    }

    /// Deterministically sample at most `max` fresh, non-bogon addresses. The
    /// returned order is newest-seen first and excludes `exclude`.
    pub fn sample(
        &self,
        max: usize,
        now_ms: u64,
        exclude: &[SocketAddr],
    ) -> Vec<AddrEntry> {
        let limit = max.min(crate::MAX_ADDR_PER_MESSAGE);
        let mut out: Vec<AddrEntry> = self
            .entries
            .values()
            .filter(|entry| self.fresh(entry, now_ms))
            .filter(|entry| !exclude.contains(&entry.socket_addr()))
            .filter(|entry| !is_bogon(entry.socket_addr().ip()))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.last_seen_ms
                .cmp(&a.last_seen_ms)
                .then_with(|| a.addr.port().cmp(&b.addr.port()))
        });
        out.truncate(limit);
        out
    }

    /// Return only the addresses for wire Addr responses.
    pub fn sample_addrs(
        &self,
        max: usize,
        now_ms: u64,
        exclude: &[SocketAddr],
    ) -> Vec<NetAddr> {
        self.sample(max, now_ms, exclude)
            .into_iter()
            .map(|entry| entry.addr)
            .collect()
    }

    /// Seed bootstrap candidate addresses, avoiding stale seeds and bogons.
    pub fn seeds(&self, max: usize, now_ms: u64) -> Vec<SocketAddr> {
        self.sample(max, now_ms, &[])
            .into_iter()
            .map(|entry| entry.socket_addr())
            .collect()
    }
}

/// Misbehavior classes and their score increments. Severe protocol violations
/// are immediate 100 points (disconnect + 24 h ban); unknown well-formed data
/// is 5; unsolicited flood is 10. Clean time decays one point per minute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Misbehavior {
    InvalidHeader,
    InvalidPow,
    InvalidBlock,
    InvalidProof,
    MalformedMessage,
    OversizedFrame,
    NonCanonicalFrame,
    UnknownData,
    UnsolicitedFlood,
    InvalidTransaction,
    InvalidCompactBlock,
    ProtocolViolation,
}

impl Misbehavior {
    pub fn points(self) -> i64 {
        match self {
            Self::InvalidHeader
            | Self::InvalidPow
            | Self::InvalidBlock
            | Self::InvalidProof
            | Self::MalformedMessage
            | Self::OversizedFrame
            | Self::NonCanonicalFrame
            | Self::InvalidCompactBlock => 100,
            Self::UnknownData => 5,
            Self::UnsolicitedFlood => 10,
            Self::InvalidTransaction | Self::ProtocolViolation => 25,
        }
    }

    pub fn immediate_ban(self) -> bool {
        self.points() >= PEER_MAX_SCORE
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BanOutcome {
    pub score: i64,
    pub banned: bool,
    pub banned_until_ms: Option<u64>,
}

#[derive(Clone, Debug)]
struct PeerScoreState {
    score: i64,
    last_decay_ms: u64,
    last_update_ms: u64,
    banned_until_ms: u64,
}

impl PeerScoreState {
    fn decay(&mut self, now_ms: u64) {
        if now_ms <= self.last_decay_ms {
            return;
        }
        let ticks = (now_ms - self.last_decay_ms) / PEER_DECAY_MS;
        if ticks > 0 {
            let decay = ticks.min(i64::MAX as u64) as i64;
            self.score = (self.score - decay).max(0);
            self.last_decay_ms = self
                .last_decay_ms
                .saturating_add(ticks.saturating_mul(PEER_DECAY_MS));
        }
    }
}

/// Bounded peer-score table keyed by IP address. Bans expire according to the
/// injected clock; expired entries can be evicted to keep the table bounded.
#[derive(Clone, Debug)]
pub struct PeerPolicy {
    peers: HashMap<IpAddr, PeerScoreState>,
    max_entries: usize,
    ban_duration_ms: u64,
    last_touched_seq: u64,
}

impl Default for PeerPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerPolicy {
    pub fn new() -> Self {
        Self::with_limits(MAX_BANS, PEER_BAN_SECONDS * 1000)
    }

    pub fn with_limits(max_entries: usize, ban_duration_ms: u64) -> Self {
        Self {
            peers: HashMap::new(),
            max_entries: max_entries.max(1),
            ban_duration_ms,
            last_touched_seq: 0,
        }
    }

    fn touch(&mut self, ip: IpAddr, now_ms: u64) -> &mut PeerScoreState {
        self.last_touched_seq = self.last_touched_seq.wrapping_add(1);
        let seq = self.last_touched_seq;
        if !self.peers.contains_key(&ip) && self.peers.len() >= self.max_entries {
            // Drop expired bans/clean entries first; then evict the least
            // recently updated entry. This is bounded and deterministic.
            self.prune(now_ms);
            if self.peers.len() >= self.max_entries {
                if let Some(oldest_ip) = self
                    .peers
                    .iter()
                    .min_by_key(|(_, state)| state.last_update_ms)
                    .map(|(ip, _)| *ip)
                {
                    self.peers.remove(&oldest_ip);
                }
            }
        }
        let state = self.peers.entry(ip).or_insert(PeerScoreState {
            score: 0,
            last_decay_ms: now_ms,
            last_update_ms: now_ms,
            banned_until_ms: 0,
        });
        state.last_update_ms = seq;
        state
    }

    pub fn is_banned(&self, ip: IpAddr, now_ms: u64) -> bool {
        self.peers
            .get(&ip)
            .is_some_and(|state| state.banned_until_ms > now_ms)
    }

    pub fn ban_until(&self, ip: IpAddr, now_ms: u64) -> Option<u64> {
        self.peers
            .get(&ip)
            .map(|state| state.banned_until_ms)
            .filter(|until| *until > now_ms)
    }

    pub fn score(&self, ip: IpAddr, now_ms: u64) -> i64 {
        self.peers.get(&ip).map_or(0, |state| {
            let mut copy = state.clone();
            copy.decay(now_ms);
            copy.score
        })
    }

    /// Record one misbehavior and return the updated score/ban state. Severe
    /// classes ban for 24 hours immediately. A ban never shortens on more bad
    /// behavior; it is extended to at least the current duration.
    pub fn misbehavior(&mut self, ip: IpAddr, kind: Misbehavior, now_ms: u64) -> BanOutcome {
        let duration = self.ban_duration_ms;
        self.record(ip, kind.points(), kind.immediate_ban(), now_ms, duration)
    }

    fn record(
        &mut self,
        ip: IpAddr,
        points: i64,
        immediate_ban: bool,
        now_ms: u64,
        duration_ms: u64,
    ) -> BanOutcome {
        let state = self.touch(ip, now_ms);
        state.decay(now_ms);
        state.score = state.score.saturating_add(points);
        if immediate_ban || state.score >= PEER_MAX_SCORE {
            let until = now_ms.saturating_add(duration_ms).max(state.banned_until_ms);
            state.banned_until_ms = until;
        }
        let banned = state.banned_until_ms > now_ms;
        BanOutcome {
            score: state.score,
            banned,
            banned_until_ms: if banned {
                Some(state.banned_until_ms)
            } else {
                None
            },
        }
    }

    pub fn add_score(&mut self, ip: IpAddr, points: i64, now_ms: u64) -> BanOutcome {
        self.record(ip, points, false, now_ms, self.ban_duration_ms)
    }

    pub fn clear(&mut self, ip: IpAddr) {
        self.peers.remove(&ip);
    }

    pub fn ban(&mut self, ip: IpAddr, now_ms: u64, duration_ms: u64) -> BanOutcome {
        self.record(ip, 0, true, now_ms, duration_ms)
    }

    /// Remove expired bans and zero-score entries.
    pub fn prune(&mut self, now_ms: u64) {
        self.peers.retain(|_, state| {
            state.decay(now_ms);
            state.banned_until_ms > now_ms || state.score > 0
        });
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeerDirection {
    Inbound,
    Outbound,
}

/// A booked connection's public metadata (stem ownership is never included).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookPeer {
    pub peer_id: PeerId,
    pub addr: SocketAddr,
    pub direction: PeerDirection,
    pub score: i64,
    pub connected_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    Accepted,
    /// The caller must remove this peer ID before adding the new connection.
    Evict(PeerId),
    Reject(&'static str),
}

/// Hard peer cap plus /16 and /48 diversity, with inbound group eviction.
#[derive(Clone, Debug)]
pub struct PeerBook {
    peers: HashMap<PeerId, BookPeer>,
    max_peers: usize,
    max_outbound: usize,
    max_inbound: usize,
    max_outbound_per_group: usize,
    max_inbound_per_group: usize,
}

impl PeerBook {
    pub fn new(max_peers: usize, max_outbound: usize, max_inbound: usize) -> Self {
        Self {
            peers: HashMap::new(),
            max_peers: max_peers.max(1),
            max_outbound: max_outbound.min(max_peers),
            max_inbound: max_inbound.min(max_peers),
            max_outbound_per_group: MAX_OUTBOUND_PER_GROUP,
            max_inbound_per_group: MAX_INBOUND_PER_GROUP,
        }
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn outbound_count(&self) -> usize {
        self.peers
            .values()
            .filter(|peer| peer.direction == PeerDirection::Outbound)
            .count()
    }

    pub fn inbound_count(&self) -> usize {
        self.peers
            .values()
            .filter(|peer| peer.direction == PeerDirection::Inbound)
            .count()
    }

    pub fn outbound_groups(&self) -> usize {
        let mut groups = std::collections::HashSet::new();
        for peer in self.peers.values() {
            if peer.direction == PeerDirection::Outbound {
                groups.insert(NetGroup::from_socket(peer.addr));
            }
        }
        groups.len()
    }

    pub fn contains(&self, peer_id: PeerId) -> bool {
        self.peers.contains_key(&peer_id)
    }

    pub fn peer(&self, peer_id: PeerId) -> Option<&BookPeer> {
        self.peers.get(&peer_id)
    }

    pub fn peers(&self) -> impl Iterator<Item = &BookPeer> {
        self.peers.values()
    }

    pub fn set_score(&mut self, peer_id: PeerId, score: i64) {
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.score = score;
        }
    }

    /// Decide admission. Inbound group eviction chooses the highest-scored
    /// (worst) inbound peer in the same group; among equal scores it evicts the
    /// newest connection, never a low-score honest peer because of age alone.
    pub fn try_admit(
        &mut self,
        peer_id: PeerId,
        addr: SocketAddr,
        direction: PeerDirection,
        score: i64,
        connected_ms: u64,
    ) -> Admission {
        if self.peers.contains_key(&peer_id) {
            return Admission::Reject("duplicate peer id");
        }
        if self.peers.len() >= self.max_peers {
            return Admission::Reject("global peer limit");
        }
        let group = NetGroup::from_socket(addr);
        match direction {
            PeerDirection::Outbound => {
                if self.outbound_count() >= self.max_outbound {
                    return Admission::Reject("outbound peer limit");
                }
                let in_group = self
                    .peers
                    .values()
                    .filter(|peer| {
                        peer.direction == PeerDirection::Outbound
                            && NetGroup::from_socket(peer.addr) == group
                    })
                    .count();
                if in_group >= self.max_outbound_per_group {
                    return Admission::Reject("outbound subnet diversity");
                }
            }
            PeerDirection::Inbound => {
                let in_group: Vec<&BookPeer> = self
                    .peers
                    .values()
                    .filter(|peer| {
                        peer.direction == PeerDirection::Inbound
                            && NetGroup::from_socket(peer.addr) == group
                    })
                    .collect();
                if in_group.len() >= self.max_inbound_per_group {
                    let victim = in_group
                        .into_iter()
                        .max_by_key(|peer| (peer.score, peer.connected_ms))
                        .map(|peer| peer.peer_id);
                    if let Some(victim) = victim {
                        if victim != peer_id {
                            return Admission::Evict(victim);
                        }
                    }
                    return Admission::Reject("inbound subnet limit");
                }
                if self.inbound_count() >= self.max_inbound {
                    return Admission::Reject("inbound peer limit");
                }
            }
        }
        self.peers.insert(
            peer_id,
            BookPeer {
                peer_id,
                addr,
                direction,
                score,
                connected_ms,
            },
        );
        Admission::Accepted
    }

    /// Remove a booked peer (for example the victim returned by `try_admit`).
    pub fn remove(&mut self, peer_id: PeerId) -> Option<BookPeer> {
        self.peers.remove(&peer_id)
    }

    pub fn clear(&mut self) {
        self.peers.clear();
    }
}

/// Re-export the clock trait at the module path used by older integrations.
pub fn _clock_check<C: Clock>(clock: &C) -> u64 {
    clock.now_ms()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ManualClock;
    use std::net::Ipv4Addr;

    #[test]
    fn bogon_filter_and_stale_cache_avoid_bad_seeds() {
        let mut cache = AddrCache::new(4);
        assert!(!cache.add("127.0.0.1:8333".parse().unwrap(), 100));
        assert!(!cache.add("10.1.2.3:8333".parse().unwrap(), 100));
        assert!(!cache.add("192.168.1.2:8333".parse().unwrap(), 100));
        assert!(!cache.add("[fe80::1]:8333".parse().unwrap(), 100));
        assert!(!cache.add("8.8.8.8:0".parse().unwrap(), 100));
        assert!(cache.add("8.8.8.8:8333".parse().unwrap(), 100));
        assert!(cache.add("[2001:4860:4860::8888]:8333".parse().unwrap(), 100));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.sample_addrs(64, 101, &[]).len(), 2);
        // Stale after the 3 h TTL.
        assert!(cache.sample_addrs(64, 100 + DEFAULT_ADDR_TTL_MS + 1, &[]).is_empty());
        assert!(cache.seeds(64, 101).len() == 2);
        // Failures are cooled down and not immediately redialed.
        cache.mark_failure("8.8.8.8:8333".parse().unwrap(), 200);
        let seeds = cache.seeds(64, 201);
        assert!(!seeds.contains(&"8.8.8.8:8333".parse().unwrap()));
        assert!(cache.seeds(64, 200 + DEFAULT_ADDR_FAILURE_COOLDOWN_MS).len() == 2);
        // LRU bound.
        for i in 1..20u8 {
            cache.add(format!("{}.{}.{}.{}:8333", 11, 0, i, 1).parse().unwrap(), 300);
        }
        assert!(cache.len() <= 4);
    }

    #[test]
    fn peer_score_ban_decay_uses_injected_clock() {
        let clock = ManualClock::new(1_000);
        let mut policy = PeerPolicy::new();
        let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));
        assert_eq!(policy.score(ip, clock.now_ms()), 0);
        let outcome = policy.misbehavior(ip, Misbehavior::UnknownData, clock.now_ms());
        assert_eq!(outcome.score, 5);
        assert!(!outcome.banned);
        let flood = policy.misbehavior(ip, Misbehavior::UnsolicitedFlood, clock.now_ms());
        assert_eq!(flood.score, 15);
        // 15 minutes of clean time decays 15 points.
        let later = clock.now_ms() + 15 * PEER_DECAY_MS;
        assert_eq!(policy.score(ip, later), 0);
        // Invalid PoW is immediate 100 and 24 h ban.
        let banned = policy.misbehavior(ip, Misbehavior::InvalidPow, later);
        assert!(banned.banned);
        assert_eq!(banned.banned_until_ms, Some(later + PEER_BAN_SECONDS * 1000));
        assert!(policy.is_banned(ip, later));
        assert!(!policy.is_banned(ip, later + PEER_BAN_SECONDS * 1000 + 1));
        // Bounded table survives many distinct IPs.
        let mut bounded = PeerPolicy::with_limits(8, 1000);
        for i in 0..50u8 {
            let addr = IpAddr::V4(Ipv4Addr::new(8, 8, 0, i));
            bounded.misbehavior(addr, Misbehavior::UnknownData, 1_000 + u64::from(i));
        }
        assert!(bounded.len() <= 8);
    }

    #[test]
    fn outbound_diversity_and_inbound_eviction() {
        let mut book = PeerBook::new(128, 11, 117);
        let mut next = 1u64;
        // At most 2 outbound peers in the same /16.
        assert_eq!(
            book.try_admit(next, "8.8.1.1:1".parse().unwrap(), PeerDirection::Outbound, 0, 1),
            Admission::Accepted
        );
        next += 1;
        assert_eq!(
            book.try_admit(next, "8.8.2.2:1".parse().unwrap(), PeerDirection::Outbound, 0, 2),
            Admission::Accepted
        );
        next += 1;
        assert!(matches!(
            book.try_admit(next, "8.8.3.3:1".parse().unwrap(), PeerDirection::Outbound, 0, 3),
            Admission::Reject(_)
        ));
        assert_eq!(book.outbound_groups(), 1);
        next += 1;
        assert_eq!(
            book.try_admit(next, "9.9.1.1:1".parse().unwrap(), PeerDirection::Outbound, 0, 4),
            Admission::Accepted
        );
        assert_eq!(book.outbound_groups(), 2);

        // Inbound cap per /16 is 8; the worst/newest score in that group is
        // evicted. One honest score-0 peer must survive seven score-95 peers.
        let mut inbound = PeerBook::new(128, 11, 117);
        let mut ids = Vec::new();
        for i in 0..8u8 {
            let peer_id = 100 + u64::from(i);
            let score = if i == 0 { 0 } else { 95 };
            assert_eq!(
                inbound.try_admit(
                    peer_id,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(7, 7, i, 1)), 1),
                    PeerDirection::Inbound,
                    score,
                    10 + u64::from(i)
                ),
                Admission::Accepted
            );
            ids.push(peer_id);
        }
        let victim = ids[7]; // newest of the score-95 peers, not honest ids[0]
        assert_eq!(inbound.peer(ids[0]).unwrap().score, 0);
        assert_eq!(
            inbound.try_admit(
                999,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(7, 7, 99, 1)), 1),
                PeerDirection::Inbound,
                0,
                100
            ),
            Admission::Evict(victim)
        );
        inbound.remove(victim);
        assert_eq!(
            inbound.try_admit(
                999,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(7, 7, 99, 1)), 1),
                PeerDirection::Inbound,
                0,
                100
            ),
            Admission::Accepted
        );
        assert_eq!(inbound.inbound_count(), 8);
        assert_eq!(inbound.len(), 8);
    }
}
