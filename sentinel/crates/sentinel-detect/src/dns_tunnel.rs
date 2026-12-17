//! DNS-tunnel detector: high-entropy labels or a high rate of unique
//! subdomains under one registered domain (§5.4). Pure; clock passed in.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;

/// How long a subdomain counts toward the rate trigger.
const RATE_WINDOW_MS: u64 = 60_000;

#[derive(Debug, Clone)]
pub struct DnsTunnelConfig {
    pub label_len: u32,
    pub entropy: f64,
    pub unique_per_min: u32,
    pub refire_ms: u64,
    pub max_keys: usize,
}

impl Default for DnsTunnelConfig {
    fn default() -> DnsTunnelConfig {
        DnsTunnelConfig {
            label_len: 20,
            entropy: 3.5,
            unique_per_min: 30,
            refire_ms: 3_600_000,
            max_keys: 4096,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DnsReason {
    HighEntropy { label: String, bits: f64 },
    HighRate { unique: u32 },
}

#[derive(Debug, Clone, PartialEq)]
pub struct DnsHit {
    pub domain: String,
    pub reason: DnsReason,
}

#[derive(Default)]
struct DomainState {
    /// Each subdomain queried in the last minute, as a keyed hash, and when it
    /// was last queried. At most `unique_per_min + 1` of them: one more than
    /// the threshold is all the rate trigger needs to know, so a flood of
    /// queries costs O(threshold) each, whatever came before (code scanning
    /// alert #55).
    seen: HashMap<u64, u64>,
    last_seen: u64,
    last_fired: Option<u64>,
}

pub struct DnsTunnel {
    cfg: DnsTunnelConfig,
    domains: HashMap<String, DomainState>,
    /// Keyed per process, so no one can choose names that collide.
    hasher: RandomState,
}

impl DnsTunnel {
    pub fn new(cfg: DnsTunnelConfig) -> DnsTunnel {
        DnsTunnel {
            cfg,
            domains: HashMap::new(),
            hasher: RandomState::new(),
        }
    }

    /// Record one resolved query name. Returns a hit when the domain just
    /// crossed a threshold.
    pub fn observe(&mut self, qname: &str, now_ms: u64) -> Option<DnsHit> {
        let qname = qname.trim_end_matches('.').to_ascii_lowercase();
        let registered = psl::domain_str(&qname)?.to_string();
        // the labels to the left of the registered domain
        let sub = qname
            .strip_suffix(&registered)
            .map(|s| s.trim_end_matches('.'))
            .unwrap_or("");

        self.evict_if_needed();
        let cfg = self.cfg.clone();
        let key = (!sub.is_empty()).then(|| self.hasher.hash_one(sub));
        let st = self.domains.entry(registered.clone()).or_default();
        st.last_seen = now_ms;

        // rate: distinct subdomains in the last minute
        st.seen
            .retain(|_, t| now_ms.saturating_sub(*t) <= RATE_WINDOW_MS);
        if let Some(key) = key {
            let cap = (cfg.unique_per_min as usize).saturating_add(1);
            if let Some(t) = st.seen.get_mut(&key) {
                *t = now_ms;
            } else if st.seen.len() < cap {
                st.seen.insert(key, now_ms);
            }
        }

        if Self::refiring(st, now_ms, cfg.refire_ms) {
            return None;
        }

        // entropy trigger on any long label
        for label in sub.split('.').filter(|l| !l.is_empty()) {
            if label.len() as u32 >= cfg.label_len {
                let bits = shannon_entropy(label);
                if bits > cfg.entropy {
                    st.last_fired = Some(now_ms);
                    return Some(DnsHit {
                        domain: registered,
                        reason: DnsReason::HighEntropy {
                            label: label.to_string(),
                            bits,
                        },
                    });
                }
            }
        }

        // rate trigger
        let unique = st.seen.len() as u32;
        if unique > cfg.unique_per_min {
            st.last_fired = Some(now_ms);
            return Some(DnsHit {
                domain: registered,
                reason: DnsReason::HighRate { unique },
            });
        }

        None
    }

    /// How many subdomains of `domain` the rate count holds right now.
    pub fn retained(&self, domain: &str) -> usize {
        self.domains.get(domain).map_or(0, |st| st.seen.len())
    }

    fn refiring(st: &DomainState, now_ms: u64, refire_ms: u64) -> bool {
        matches!(st.last_fired, Some(last) if now_ms.saturating_sub(last) < refire_ms)
    }

    fn evict_if_needed(&mut self) {
        if self.domains.len() < self.cfg.max_keys {
            return;
        }
        if let Some(k) = self
            .domains
            .iter()
            .min_by_key(|(_, s)| s.last_seen)
            .map(|(k, _)| k.clone())
        {
            self.domains.remove(&k);
        }
    }
}

/// Shannon entropy in bits per character.
fn shannon_entropy(s: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_default() += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    let n = n as f64;
    -counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            p * p.log2()
        })
        .sum::<f64>()
}
