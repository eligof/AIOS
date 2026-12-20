use sentinel_detect::dns_tunnel::{DnsReason, DnsTunnel, DnsTunnelConfig};

fn cfg() -> DnsTunnelConfig {
    DnsTunnelConfig {
        label_len: 20,
        entropy: 3.5,
        unique_per_min: 30,
        refire_ms: 3_600_000,
        max_keys: 1024,
    }
}

#[test]
fn a_long_high_entropy_label_fires() {
    let mut d = DnsTunnel::new(cfg());
    // 32 hex-ish chars, high entropy, under evil.example
    let q = "a9f3c7e1b5d82604f1a7c3e9b2d6085f.evil.example";
    let hit = d.observe(q, 0).expect("high-entropy label fires");
    assert_eq!(hit.domain, "evil.example");
    assert!(matches!(hit.reason, DnsReason::HighEntropy { .. }));
}

#[test]
fn an_ordinary_name_does_not_fire() {
    let mut d = DnsTunnel::new(cfg());
    assert!(d.observe("www.wikipedia.org", 0).is_none());
    assert!(d.observe("mail.google.com", 1000).is_none());
}

#[test]
fn many_unique_subdomains_a_minute_fires() {
    let mut d = DnsTunnel::new(cfg());
    let mut hit = None;
    for i in 0..31u64 {
        // short labels (no entropy trigger), but many of them, same registered domain
        hit = d.observe(&format!("s{i}.tun.example"), i * 1_000);
    }
    let h = hit.expect("rate trigger");
    assert!(matches!(h.reason, DnsReason::HighRate { .. }));
    assert_eq!(h.domain, "tun.example");
}

#[test]
fn a_domain_does_not_refire_within_the_hour() {
    let mut d = DnsTunnel::new(cfg());
    let q = "a9f3c7e1b5d82604f1a7c3e9b2d6085f.evil.example";
    assert!(d.observe(q, 0).is_some());
    assert!(d
        .observe("b8e2d6f0a4c71593e0b6d2f8a1c5074e.evil.example", 1_000)
        .is_none());
}

/// Code scanning alert #55: a flood of queries over a few subdomains keeps one entry per
/// subdomain, not one per query, so each query costs the same however many came before.
#[test]
fn repeated_subdomains_are_held_once_each() {
    let mut d = DnsTunnel::new(cfg());
    for i in 0..10_000u64 {
        assert!(d.observe(&format!("s{}.tun.example", i % 5), i).is_none());
    }
    assert_eq!(d.retained("tun.example"), 5);
}

/// Past the threshold there is nothing more to learn: a domain holds at most
/// `unique_per_min + 1` subdomains, and still fires.
#[test]
fn a_domain_holds_at_most_one_more_than_the_threshold() {
    let mut d = DnsTunnel::new(cfg());
    let mut hits = 0;
    for i in 0..1_000u64 {
        if d.observe(&format!("s{i}.tun.example"), i * 10).is_some() {
            hits += 1;
        }
    }
    assert_eq!(hits, 1, "fires once, then the hour's cooldown");
    assert!(
        d.retained("tun.example") <= 31,
        "{}",
        d.retained("tun.example")
    );
}

/// Hiding the unique names among a flood of one repeated name does not lower the count.
#[test]
fn uniques_among_a_flood_of_repeats_still_fire() {
    let mut d = DnsTunnel::new(cfg());
    let mut hit = None;
    for i in 0..30u64 {
        for j in 0..300u64 {
            assert!(d.observe("www.tun.example", i * 1_000 + j).is_none());
        }
        hit = d.observe(&format!("s{i}.tun.example"), i * 1_000 + 500);
    }
    // `www` and s0..s29: 31 names, one past the threshold.
    let h = hit.expect("rate trigger");
    assert_eq!(h.reason, DnsReason::HighRate { unique: 31 });
}

/// A subdomain last seen more than a minute ago no longer counts.
#[test]
fn a_subdomain_seen_over_a_minute_ago_is_forgotten() {
    let mut d = DnsTunnel::new(cfg());
    for i in 0..20u64 {
        assert!(d.observe(&format!("s{i}.tun.example"), i).is_none());
    }
    for i in 20..31u64 {
        assert!(d
            .observe(&format!("s{i}.tun.example"), 70_000 + i)
            .is_none());
    }
    assert_eq!(d.retained("tun.example"), 11);
}

/// Code scanning alert #101: a full table of domains queried in turn, least
/// recently queried first, keeps every domain's count: a tracked domain
/// never makes room. Each used to evict itself before its own query, and
/// none reached the rate.
#[test]
fn a_full_table_queried_in_turn_keeps_every_count() {
    let mut d = DnsTunnel::new(DnsTunnelConfig {
        max_keys: 4,
        ..cfg()
    });
    let mut fired = Vec::new();
    for i in 0..31u64 {
        for n in 0..4u64 {
            if let Some(h) = d.observe(&format!("s{i}.tun{n}.example"), i * 100 + n) {
                assert_eq!(h.reason, DnsReason::HighRate { unique: 31 });
                fired.push(h.domain);
            }
        }
    }
    assert_eq!(fired.len(), 4, "{fired:?}");
}

/// One domain more than the table holds, queried in turn, pushes out a live
/// domain at every query: the detector says it is saturated, once per
/// `refire_ms`.
#[test]
fn evicting_a_live_domain_reports_saturation_once() {
    let mut d = DnsTunnel::new(DnsTunnelConfig {
        max_keys: 4,
        ..cfg()
    });
    let mut hits = Vec::new();
    for i in 0..31u64 {
        for n in 0..5u64 {
            if let Some(h) = d.observe(&format!("s{i}.tun{n}.example"), i * 100 + n) {
                hits.push(h);
            }
        }
    }
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].domain, "tun4.example");
    assert_eq!(hits[0].reason, DnsReason::Saturated { domains: 4 });
}

/// Evicting a domain last queried over a minute ago is housekeeping.
#[test]
fn evicting_a_stale_domain_reports_nothing() {
    let mut d = DnsTunnel::new(DnsTunnelConfig {
        max_keys: 2,
        ..cfg()
    });
    assert!(d.observe("www.a.example", 0).is_none());
    assert!(d.observe("www.b.example", 0).is_none());
    assert!(d.observe("www.c.example", 60_001).is_none());
}
