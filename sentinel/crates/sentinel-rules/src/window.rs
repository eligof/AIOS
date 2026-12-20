//! A pure sliding-window counter. The caller passes monotonic milliseconds.

use std::collections::{HashMap, VecDeque};

/// The most keys one windowed rule tracks (code scanning alert #62).
pub const MAX_KEYS: usize = 4096;

#[derive(Debug, Clone)]
pub struct WindowState {
    count: u32,
    within_ms: u64,
    keys: HashMap<String, VecDeque<u64>>,
    /// When an eviction of live keys was last reported
    /// ([`Recorded::saturated`]).
    last_saturated: Option<u64>,
}

/// What one event did to a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    /// At least `count` events for the key fall within the window.
    pub fired: bool,
    /// Making room for the key evicted keys still inside the window (code
    /// scanning alert #103), and this many keys were tracked: past
    /// [`MAX_KEYS`] live keys the rule no longer counts every key's events,
    /// so an evicted key's count starts over and its threshold can be
    /// dodged. Reported at most once a window.
    pub saturated: Option<usize>,
}

impl WindowState {
    pub fn new(count: u32, within_ms: u64) -> WindowState {
        WindowState {
            count,
            within_ms,
            keys: HashMap::new(),
            last_saturated: None,
        }
    }

    /// [`WindowState::observe`], for the hit alone.
    pub fn record(&mut self, key: &str, now_ms: u64) -> bool {
        self.observe(key, now_ms).fired
    }

    /// Record one matching event for `key` at `now_ms`: whether at least
    /// `count` events for that key fall within the last `within_ms`, and
    /// whether making room for it evicted live keys.
    ///
    /// Bounded (code scanning alert #62): a key keeps only its latest `count`
    /// events, all the decision needs, and at most [`MAX_KEYS`] keys are
    /// tracked -- see [`WindowState::make_room`]. Only a key not tracked yet
    /// makes room: one that is here keeps its events, however full the map.
    pub fn observe(&mut self, key: &str, now_ms: u64) -> Recorded {
        let mut saturated = None;
        if self.keys.len() >= MAX_KEYS && !self.keys.contains_key(key) {
            saturated = self.make_room(now_ms);
        }
        let cap = self.count.max(1) as usize;
        let dq = self.keys.entry(key.to_string()).or_default();
        dq.push_back(now_ms);
        while dq.len() > cap {
            dq.pop_front();
        }
        while let Some(&front) = dq.front() {
            if now_ms.saturating_sub(front) > self.within_ms {
                dq.pop_front();
            } else {
                break;
            }
        }
        Recorded {
            fired: dq.len() as u32 >= self.count,
            saturated,
        }
    }

    /// Room for new keys: every key whose window has passed goes -- it can
    /// no longer count towards a hit -- and if that leaves more than three
    /// quarters of [`MAX_KEYS`], live keys go down to that: those with the
    /// fewest events in the window first, the least recently seen among
    /// equals (code scanning alert #103), so the keys closest to a hit stay.
    /// Either way a quarter of the map is free after, so this runs at most
    /// once per `MAX_KEYS / 4` new keys. Returns how many keys there were
    /// when live keys went and none was reported within the last window.
    fn make_room(&mut self, now_ms: u64) -> Option<usize> {
        let within = self.within_ms;
        self.keys.retain(|_, dq| {
            dq.back()
                .is_some_and(|&t| now_ms.saturating_sub(t) <= within)
        });
        let keep = MAX_KEYS - MAX_KEYS / 4;
        let live = self.keys.len();
        if live <= keep {
            return None;
        }
        let mut seen: Vec<(usize, u64, &String)> = self
            .keys
            .iter()
            .map(|(k, dq)| {
                // Only the events still inside the window count towards a hit.
                let live = dq
                    .iter()
                    .filter(|&&t| now_ms.saturating_sub(t) <= within)
                    .count();
                (live, dq.back().copied().unwrap_or(0), k)
            })
            .collect();
        let drop = seen.len() - keep;
        seen.select_nth_unstable(drop - 1);
        let gone: Vec<String> = seen[..drop].iter().map(|(_, _, k)| (*k).clone()).collect();
        for k in gone {
            self.keys.remove(&k);
        }
        let quiet = self
            .last_saturated
            .is_none_or(|t| now_ms.saturating_sub(t) > within);
        if !quiet {
            return None;
        }
        self.last_saturated = Some(now_ms);
        Some(live)
    }

    /// How many timestamps `key` holds.
    pub fn held(&self, key: &str) -> usize {
        self.keys.get(key).map_or(0, VecDeque::len)
    }

    /// How many keys are tracked.
    pub fn keys(&self) -> usize {
        self.keys.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Code scanning alert #62: one key flooded with events keeps only the
    /// latest `count` -- all the decision needs.
    #[test]
    fn a_key_holds_at_most_count_timestamps() {
        let mut w = WindowState::new(3, 60_000);
        for t in 0..1000 {
            w.record("a", t);
        }
        assert_eq!(w.held("a"), 3);
        assert!(w.record("a", 1000), "still fires");
    }

    /// Code scanning alert #62: a key whose window has passed is dropped, not
    /// kept until the same key comes again.
    #[test]
    fn keys_whose_window_has_passed_are_dropped() {
        let mut w = WindowState::new(2, 10_000);
        for i in 0..MAX_KEYS {
            w.record(&format!("/tmp/x{i}"), 0);
        }
        w.record("late", 10_001);
        assert_eq!(w.keys(), 1, "only the live key is left");
    }

    /// Code scanning alert #103: flooding a full window with new keys evicts
    /// live ones, and that is reported, once a window -- the evicted key's
    /// count started over, so its threshold could be dodged.
    #[test]
    fn evicting_live_keys_is_reported_once_a_window() {
        let mut w = WindowState::new(3, 60_000);
        let mut reports = Vec::new();
        for i in 0..2 * MAX_KEYS {
            let r = w.observe(&format!("/tmp/x{i}"), i as u64);
            if let Some(n) = r.saturated {
                reports.push((i, n));
            }
        }
        assert_eq!(
            reports,
            vec![(MAX_KEYS, MAX_KEYS)],
            "once, when the map first filled"
        );
        // A window later, it is reported again.
        let mut again = None;
        for i in 0..=MAX_KEYS {
            let r = w.observe(&format!("/tmp/y{i}"), 60_001 + 2 * MAX_KEYS as u64);
            again = again.or(r.saturated);
        }
        assert!(again.is_some());
    }

    /// Code scanning alert #103: the keys closest to a hit are evicted last,
    /// so a key one event short of its threshold outlives the one-event keys
    /// flooded in after it, and still fires.
    #[test]
    fn the_keys_closest_to_a_hit_are_evicted_last() {
        let mut w = WindowState::new(3, 3_600_000);
        assert!(!w.record("evil", 0));
        assert!(!w.record("evil", 1));
        for i in 0..4 * MAX_KEYS {
            w.record(&format!("/tmp/x{i}"), 2 + i as u64);
        }
        assert_eq!(w.held("evil"), 2);
        assert!(w.record("evil", 3 + 4 * MAX_KEYS as u64));
    }

    /// Code scanning alert #103: what ranks a key is its events still inside
    /// the window, not the ones it holds from before.
    #[test]
    fn stale_events_do_not_keep_a_key() {
        let mut w = WindowState::new(3, 1_000);
        // Two events; by the flood only the second is inside the window.
        w.record("old", 0);
        w.record("old", 600);
        assert_eq!(w.held("old"), 2);
        for i in 0..=MAX_KEYS {
            w.record(&format!("/tmp/x{i}"), 1_200);
        }
        // One live event, like each flood key, and the least recently seen:
        // it goes first. Ranked by the two it holds, it would have stayed.
        assert_eq!(w.held("old"), 0, "evicted");
    }

    /// Passed keys make room first: dropping them is no saturation.
    #[test]
    fn dropping_passed_keys_is_not_reported() {
        let mut w = WindowState::new(2, 10_000);
        for i in 0..MAX_KEYS {
            w.record(&format!("/tmp/x{i}"), 0);
        }
        assert_eq!(w.observe("late", 10_001).saturated, None);
    }

    /// Code scanning alert #62: distinct keys inside one window -- a process
    /// that changes its destination or path on every event -- are capped.
    #[test]
    fn the_keys_held_are_capped() {
        let mut w = WindowState::new(2, 3_600_000);
        for i in 0..3 * MAX_KEYS {
            w.record(&format!("/tmp/x{i}"), i as u64);
        }
        assert!(w.keys() <= MAX_KEYS, "{} keys", w.keys());
        // The newest keys are the ones kept.
        assert!(w.record(&format!("/tmp/x{}", 3 * MAX_KEYS - 1), 3 * MAX_KEYS as u64));
    }
}
