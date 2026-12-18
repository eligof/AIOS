//! A pure sliding-window counter. The caller passes monotonic milliseconds.

use std::collections::{HashMap, VecDeque};

/// The most keys one windowed rule tracks (code scanning alert #62).
pub const MAX_KEYS: usize = 4096;

#[derive(Debug, Clone)]
pub struct WindowState {
    count: u32,
    within_ms: u64,
    keys: HashMap<String, VecDeque<u64>>,
}

impl WindowState {
    pub fn new(count: u32, within_ms: u64) -> WindowState {
        WindowState {
            count,
            within_ms,
            keys: HashMap::new(),
        }
    }

    /// Record one matching event for `key` at `now_ms`. Returns true when at
    /// least `count` events for that key fall within the last `within_ms`.
    ///
    /// Bounded (code scanning alert #62): a key keeps only its latest `count`
    /// events, all the decision needs, and at most [`MAX_KEYS`] keys are
    /// tracked -- see [`WindowState::make_room`].
    pub fn record(&mut self, key: &str, now_ms: u64) -> bool {
        if self.keys.len() >= MAX_KEYS && !self.keys.contains_key(key) {
            self.make_room(now_ms);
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
        dq.len() as u32 >= self.count
    }

    /// Room for new keys: every key whose window has passed goes -- it can
    /// no longer count towards a hit -- and if that leaves more than three
    /// quarters of [`MAX_KEYS`], the keys seen least recently go down to that.
    /// Either way a quarter of the map is free after, so this runs at most
    /// once per `MAX_KEYS / 4` new keys.
    fn make_room(&mut self, now_ms: u64) {
        let within = self.within_ms;
        self.keys.retain(|_, dq| {
            dq.back()
                .is_some_and(|&t| now_ms.saturating_sub(t) <= within)
        });
        let keep = MAX_KEYS - MAX_KEYS / 4;
        if self.keys.len() <= keep {
            return;
        }
        let mut seen: Vec<(u64, &String)> = self
            .keys
            .iter()
            .map(|(k, dq)| (dq.back().copied().unwrap_or(0), k))
            .collect();
        let drop = seen.len() - keep;
        seen.select_nth_unstable(drop - 1);
        let gone: Vec<String> = seen[..drop].iter().map(|(_, k)| (*k).clone()).collect();
        for k in gone {
            self.keys.remove(&k);
        }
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
