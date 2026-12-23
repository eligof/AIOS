use sentinel_detect::beacon::{Beacon, BeaconConfig, BeaconHit, BeaconReason};

/// `(count, cov)` of a periodic hit; panics on any other.
fn periodic(h: &BeaconHit) -> (u32, f64) {
    match h.reason {
        BeaconReason::Periodic { count, cov, .. } => (count, cov),
        r => panic!("not periodic: {r:?}"),
    }
}

fn cfg() -> BeaconConfig {
    BeaconConfig {
        min_connects: 6,
        max_cov: 0.2,
        window_ms: 3_600_000,
        refire_ms: 3_600_000,
        max_keys: 1024,
    }
}

#[test]
fn perfectly_periodic_traffic_fires() {
    let mut b = Beacon::new(cfg());
    let mut hit = None;
    for i in 0..6u64 {
        hit = b.observe("/tmp/implant", "203.0.113.5", 443, i * 100_000);
    }
    let h = hit.expect("fires on the 6th periodic connect");
    assert_eq!(h.dest, "203.0.113.5");
    let (count, cov) = periodic(&h);
    assert!(cov <= 0.2);
    assert_eq!(count, 6);
}

/// Spec 2026-12-23 §3.5: a person reads "about every minute", not a coefficient of variation.
#[test]
fn a_hit_says_how_often() {
    for (times, want) in [
        ([0u64, 60_000, 120_000, 180_000, 240_000, 300_000], 60_000),
        // Jittered: the mean of the gaps.
        ([0, 100_000, 205_000, 300_000, 402_000, 498_000], 99_600),
    ] {
        let mut b = Beacon::new(cfg());
        let mut hit = None;
        for t in times {
            hit = b.observe("/tmp/implant", "203.0.113.5", 443, t);
        }
        let hit = hit.expect("fires on the 6th connect");
        assert!(
            matches!(hit.reason, BeaconReason::Periodic { interval_ms, .. } if interval_ms == want),
            "{:?}, want {want}",
            hit.reason
        );
    }
}

#[test]
fn low_jitter_still_fires() {
    let mut b = Beacon::new(cfg());
    let times = [0u64, 100_000, 205_000, 300_000, 402_000, 498_000];
    let mut hit = None;
    for t in times {
        hit = b.observe("/tmp/implant", "203.0.113.5", 443, t);
    }
    assert!(hit.is_some(), "about 5% jitter is still periodic");
}

#[test]
fn irregular_traffic_does_not_fire() {
    let mut b = Beacon::new(cfg());
    let times = [0u64, 5_000, 400_000, 410_000, 900_000, 905_000];
    let mut hit = None;
    for t in times {
        hit = b.observe("/usr/bin/curl", "203.0.113.9", 443, t);
    }
    assert!(hit.is_none());
}

#[test]
fn too_few_connects_does_not_fire() {
    let mut b = Beacon::new(cfg());
    for i in 0..5u64 {
        assert!(b
            .observe("/tmp/x", "203.0.113.5", 443, i * 100_000)
            .is_none());
    }
}

#[test]
fn a_key_does_not_refire_within_the_hour() {
    let mut b = Beacon::new(cfg());
    for i in 0..6u64 {
        b.observe("/tmp/x", "203.0.113.5", 443, i * 100_000);
    }
    // another periodic connect shortly after: no second alert
    assert!(b.observe("/tmp/x", "203.0.113.5", 443, 600_000).is_none());
}

#[test]
fn a_wall_clock_that_steps_back_does_not_panic() {
    // The times are kept in arrival order; the last one is earlier.
    let mut b = Beacon::new(cfg());
    for t in [100_000u64, 200_000, 300_000, 400_000, 500_000, 450_000] {
        let _ = b.observe("/tmp/implant", "203.0.113.5", 443, t);
    }
}

/// Code scanning alert #52: one key's history is capped, so a flood of connects to one
/// destination costs the same per event as a handful, not a scan of the whole hour.
#[test]
fn one_key_keeps_at_most_max_samples_connects() {
    let mut b = Beacon::new(BeaconConfig {
        refire_ms: 0,
        ..cfg()
    });
    let mut last = None;
    for i in 0..1_000u64 {
        if let Some(h) = b.observe("/tmp/implant", "203.0.113.5", 443, i * 1_000) {
            last = Some(h);
        }
    }
    let h = last.expect("still periodic, still fires");
    assert_eq!(
        periodic(&h).0 as usize,
        sentinel_detect::beacon::MAX_SAMPLES
    );
}

/// A `min_connects` above the cap still fires: the cap never holds fewer than that.
#[test]
fn a_min_connects_above_the_cap_still_fires() {
    let n = sentinel_detect::beacon::MAX_SAMPLES as u32 + 10;
    let mut b = Beacon::new(BeaconConfig {
        min_connects: n,
        ..cfg()
    });
    let mut hit = None;
    for i in 0..u64::from(n) {
        hit = b.observe("/tmp/implant", "203.0.113.5", 443, i * 1_000);
    }
    assert_eq!(periodic(&hit.expect("fires at min_connects")).0, n);
}

/// Code scanning alert #100: a full table of keys visited in turn, least
/// recently seen first, keeps every key's history: a tracked key never makes
/// room. Each used to evict itself before its own connect, and none fired.
#[test]
fn a_full_table_visited_in_turn_keeps_every_history() {
    let mut b = Beacon::new(BeaconConfig {
        max_keys: 4,
        ..cfg()
    });
    let mut fired = Vec::new();
    for round in 0..6u64 {
        for d in 0..4u64 {
            let dest = format!("203.0.113.{d}");
            if let Some(h) = b.observe("/tmp/implant", &dest, 443, round * 100_000 + d) {
                assert!(
                    matches!(h.reason, BeaconReason::Periodic { count: 6, .. }),
                    "{h:?}"
                );
                fired.push(h.dest);
            }
        }
    }
    assert_eq!(
        fired.len(),
        4,
        "every key fires on its 6th connect: {fired:?}"
    );
    assert_eq!(b.samples("/tmp/implant", "203.0.113.0", 443), 6);
}

/// One key more than the table holds, visited in turn, pushes out a live key
/// at every connect: the detector says it is saturated, once a window.
#[test]
fn evicting_a_live_key_reports_saturation_once_a_window() {
    let mut b = Beacon::new(BeaconConfig {
        max_keys: 4,
        ..cfg()
    });
    let mut hits = Vec::new();
    for round in 0..6u64 {
        for d in 0..5u64 {
            let dest = format!("203.0.113.{d}");
            if let Some(h) = b.observe("/tmp/implant", &dest, 443, round * 100_000 + d) {
                hits.push((round, h));
            }
        }
    }
    assert_eq!(hits.len(), 1, "{hits:?}");
    let (round, h) = &hits[0];
    assert_eq!(*round, 0, "the fifth key's first connect");
    assert_eq!(h.dest, "203.0.113.4");
    assert_eq!(h.reason, BeaconReason::Saturated { keys: 4 });
    // A window later it is reported again.
    let h = b
        .observe("/tmp/implant", "203.0.113.9", 443, 3_700_000)
        .expect("saturated again an hour on");
    assert!(matches!(h.reason, BeaconReason::Saturated { .. }), "{h:?}");
}

/// Evicting a key last seen before the window is ordinary housekeeping.
#[test]
fn evicting_a_stale_key_reports_nothing() {
    let mut b = Beacon::new(BeaconConfig {
        max_keys: 2,
        ..cfg()
    });
    assert!(b.observe("/usr/bin/curl", "203.0.113.1", 443, 0).is_none());
    assert!(b.observe("/usr/bin/curl", "203.0.113.2", 443, 0).is_none());
    assert!(b
        .observe("/usr/bin/curl", "203.0.113.3", 443, 3_600_001)
        .is_none());
}
