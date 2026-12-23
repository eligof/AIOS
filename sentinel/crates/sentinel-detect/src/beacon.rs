//! C2 beacon detector: periodic connects to the same destination (§5.4).
//! Pure — the caller supplies the clock and has already dropped allow-listed
//! destinations and executables.

use std::collections::{HashMap, VecDeque};

/// The most connects one key keeps, unless `min_connects` asks for more: the
/// statistics run over the latest ones (code scanning alert #52).
pub const MAX_SAMPLES: usize = 64;

#[derive(Debug, Clone)]
pub struct BeaconConfig {
    pub min_connects: u32,
    pub max_cov: f64,
    /// Sliding window for the interval statistics (default 1h).
    pub window_ms: u64,
    /// Minimum gap between two alerts for the same key (default 1h).
    pub refire_ms: u64,
    /// Cap on tracked keys; the least-recently-seen is evicted past it.
    pub max_keys: usize,
}

impl Default for BeaconConfig {
    fn default() -> BeaconConfig {
        BeaconConfig {
            min_connects: 6,
            max_cov: 0.2,
            window_ms: 3_600_000,
            refire_ms: 3_600_000,
            max_keys: 4096,
        }
    }
}

/// Why a beacon detection fired.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BeaconReason {
    /// The key's connects are periodic: `count` of them, `interval_ms` apart
    /// on average, with this coefficient of variation.
    Periodic {
        count: u32,
        interval_ms: u64,
        cov: f64,
    },
    /// The table is full and a key still inside the window was evicted to
    /// make room for this one (code scanning alert #100): past `max_keys`
    /// live keys the detector no longer sees every key's history, so a
    /// beacon hidden among enough others could go unseen. At most once a
    /// window.
    Saturated { keys: usize },
}

/// A fired beacon detection: the key it names, and why.
#[derive(Debug, Clone, PartialEq)]
pub struct BeaconHit {
    pub exe: String,
    pub dest: String,
    pub port: u16,
    pub reason: BeaconReason,
}

#[derive(Default)]
struct KeyState {
    times: VecDeque<u64>,
    last_seen: u64,
    last_fired: Option<u64>,
}

pub struct Beacon {
    cfg: BeaconConfig,
    keys: HashMap<(String, String, u16), KeyState>,
    /// When a live key was last evicted with a hit ([`BeaconReason::Saturated`]).
    last_saturated: Option<u64>,
}

impl Beacon {
    pub fn new(cfg: BeaconConfig) -> Beacon {
        Beacon {
            cfg,
            keys: HashMap::new(),
            last_saturated: None,
        }
    }

    /// Record one connect. Returns a hit when the key just became a beacon,
    /// or when making room for it evicted a key still inside the window.
    ///
    /// Only a key not tracked yet makes room (code scanning alert #100): one
    /// that is already here keeps its history, however full the table. It
    /// used to be evicted first, so 4096 keys visited in turn each lost
    /// their own history before every connect, and none ever fired.
    pub fn observe(&mut self, exe: &str, dest: &str, port: u16, now_ms: u64) -> Option<BeaconHit> {
        let key = (exe.to_string(), dest.to_string(), port);
        let mut saturated = None;
        if !self.keys.contains_key(&key) {
            saturated = self.make_room(now_ms);
        }
        let cfg = self.cfg.clone();
        let st = self.keys.entry(key).or_default();
        st.last_seen = now_ms;
        st.times.push_back(now_ms);
        // Bounded twice over: by the window and by the sample cap, so one key
        // flooded with connects costs O(cap) per event (code scanning alert #52).
        let cap = MAX_SAMPLES.max(cfg.min_connects as usize);
        while st.times.len() > cap {
            st.times.pop_front();
        }
        while let Some(&front) = st.times.front() {
            if now_ms.saturating_sub(front) > cfg.window_ms {
                st.times.pop_front();
            } else {
                break;
            }
        }

        let saturated_hit = saturated.map(|keys| BeaconHit {
            exe: exe.to_string(),
            dest: dest.to_string(),
            port,
            reason: BeaconReason::Saturated { keys },
        });
        if (st.times.len() as u32) < cfg.min_connects {
            return saturated_hit;
        }
        // The cooldown first: it is the cheap check, and it alone decides
        // nothing fires.
        if let Some(last) = st.last_fired {
            if now_ms.saturating_sub(last) < cfg.refire_ms {
                return saturated_hit;
            }
        }
        let (mean, cov) = spacing(st.times.make_contiguous());
        if cov > cfg.max_cov {
            return saturated_hit;
        }
        st.last_fired = Some(now_ms);
        Some(BeaconHit {
            exe: exe.to_string(),
            dest: dest.to_string(),
            port,
            reason: BeaconReason::Periodic {
                count: st.times.len() as u32,
                interval_ms: mean.round() as u64,
                cov,
            },
        })
    }

    /// Below `max_keys`, nothing. At it, evict the least recently seen key,
    /// and return how many keys there are if that one was still inside the
    /// window and no saturation was reported within the last window.
    fn make_room(&mut self, now_ms: u64) -> Option<usize> {
        if self.keys.len() < self.cfg.max_keys {
            return None;
        }
        let (k, last_seen) = self
            .keys
            .iter()
            .min_by_key(|(_, s)| s.last_seen)
            .map(|(k, s)| (k.clone(), s.last_seen))?;
        self.keys.remove(&k);
        let live = now_ms.saturating_sub(last_seen) <= self.cfg.window_ms;
        let quiet = !matches!(self.last_saturated,
            Some(t) if now_ms.saturating_sub(t) < self.cfg.window_ms);
        if live && quiet {
            self.last_saturated = Some(now_ms);
            return Some(self.keys.len() + 1);
        }
        None
    }

    /// How many connects of a key the statistics hold right now.
    pub fn samples(&self, exe: &str, dest: &str, port: u16) -> usize {
        self.keys
            .get(&(exe.to_string(), dest.to_string(), port))
            .map_or(0, |s| s.times.len())
    }
}

/// The gaps between sorted times: their mean, and their coefficient of
/// variation (stddev / mean). Fewer than two times, or a zero mean, counts as
/// perfectly periodic (0.0). A time earlier than the one before it (the wall
/// clock stepped back) counts as a zero gap.
fn spacing(times: &[u64]) -> (f64, f64) {
    if times.len() < 2 {
        return (0.0, 0.0);
    }
    let intervals: Vec<f64> = times
        .windows(2)
        .map(|w| w[1].saturating_sub(w[0]) as f64)
        .collect();
    let n = intervals.len() as f64;
    let mean = intervals.iter().sum::<f64>() / n;
    if mean == 0.0 {
        return (0.0, 0.0);
    }
    let var = intervals.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
    (mean, var.sqrt() / mean)
}
