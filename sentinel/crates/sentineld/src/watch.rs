//! The `WatchAlerts` subscribers (spec §10.1): every alert the daemon raises
//! is handed to each of them.
//!
//! Bounded (code scanning alert #50): each subscriber gets a queue of
//! [`WATCH_QUEUE`] alerts, and one that falls that far behind is dropped
//! rather than buffered without limit -- a `wheel` peer that subscribes and
//! stops reading must not grow the daemon's memory.

use crate::alert::Alert;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};

/// Alerts one subscriber may have queued, unread, before it is dropped.
pub const WATCH_QUEUE: usize = 64;

/// Subscribers a `wheel` peer may hold at once, all such peers together.
pub const MAX_WATCHERS: usize = 16;

struct Sub {
    id: u64,
    tx: SyncSender<Arc<Alert>>,
    /// Root's: not counted against [`MAX_WATCHERS`].
    reserved: bool,
}

#[derive(Default)]
struct Subs {
    list: Vec<Sub>,
    next_id: u64,
}

#[derive(Default)]
pub struct WatchHub {
    subs: Mutex<Subs>,
}

/// One subscriber's end. Dropping it leaves the hub at once.
pub struct Subscription<'a> {
    hub: &'a WatchHub,
    id: u64,
    pub rx: Receiver<Arc<Alert>>,
}

impl Drop for Subscription<'_> {
    fn drop(&mut self) {
        if let Ok(mut subs) = self.hub.subs.lock() {
            subs.list.retain(|s| s.id != self.id);
        }
    }
}

impl WatchHub {
    pub fn new() -> WatchHub {
        WatchHub::default()
    }

    /// A new subscriber: the alerts raised from now on. `reserved` is for
    /// root, whom `wheel` peers holding every [`MAX_WATCHERS`] slot must not
    /// shut out; `None` when the slots are taken.
    pub fn subscribe(&self, reserved: bool) -> Option<Subscription<'_>> {
        let mut subs = self.subs.lock().ok()?;
        if !reserved && subs.list.iter().filter(|s| !s.reserved).count() >= MAX_WATCHERS {
            return None;
        }
        let (tx, rx) = sync_channel(WATCH_QUEUE);
        let id = subs.next_id;
        subs.next_id += 1;
        subs.list.push(Sub { id, tx, reserved });
        Some(Subscription { hub: self, id, rx })
    }

    /// Hand `a` to every subscriber, never blocking: one whose queue is full,
    /// or whose receiver is gone, is dropped.
    pub fn publish(&self, a: &Alert) {
        let a = Arc::new(a.clone());
        if let Ok(mut subs) = self.subs.lock() {
            // Full or disconnected alike: that subscriber is done.
            subs.list.retain(|s| s.tx.try_send(a.clone()).is_ok());
        }
    }

    /// How many subscribers there are.
    pub fn len(&self) -> usize {
        self.subs.lock().map_or(0, |s| s.list.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn an_alert(id: &str) -> Alert {
        Alert {
            id: id.to_string(),
            ts: String::new(),
            rule: "r".to_string(),
            severity: "high".to_string(),
            action: "alert".to_string(),
            mode: "enforce".to_string(),
            outcome: "alerted".to_string(),
            message: String::new(),
            process: None,
            ancestors: vec![],
            event: serde_json::json!({}),
            context: vec![],
            prev_hash: crate::alert::GENESIS.to_string(),
            hash: String::new(),
        }
    }

    #[test]
    fn a_subscriber_gets_every_alert_published_after_it_subscribed() {
        let hub = WatchHub::new();
        hub.publish(&an_alert("A0"));
        let sub = hub.subscribe(false).unwrap();
        hub.publish(&an_alert("A1"));
        hub.publish(&an_alert("A2"));
        assert_eq!(sub.rx.try_recv().unwrap().id, "A1");
        assert_eq!(sub.rx.try_recv().unwrap().id, "A2");
        assert!(sub.rx.try_recv().is_err());
    }

    /// Code scanning alert #50: a subscriber that stops reading holds at most
    /// `WATCH_QUEUE` alerts, then is dropped -- its receiver ends after those.
    #[test]
    fn a_subscriber_that_stops_reading_is_dropped_once_its_queue_is_full() {
        let hub = WatchHub::new();
        let stalled = hub.subscribe(false).unwrap();
        let live = hub.subscribe(false).unwrap();
        for i in 0..WATCH_QUEUE + 10 {
            hub.publish(&an_alert(&format!("A{i}")));
            while live.rx.try_recv().is_ok() {}
        }
        assert_eq!(hub.len(), 1, "only the reading subscriber is kept");
        let held: Vec<String> = stalled.rx.try_iter().map(|a| a.id.clone()).collect();
        assert_eq!(held.len(), WATCH_QUEUE);
        assert_eq!(held[0], "A0");
        assert!(matches!(
            stalled.rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
    }

    /// Review of #50: a subscriber whose client has gone leaves the hub when its
    /// stream ends, not at the next alert, which on a quiet host may never come.
    #[test]
    fn a_dropped_subscription_leaves_the_hub_at_once() {
        let hub = WatchHub::new();
        let sub = hub.subscribe(false).unwrap();
        assert_eq!(hub.len(), 1);
        drop(sub);
        assert_eq!(hub.len(), 0);
    }

    /// Review of #50: `wheel` peers together hold at most `MAX_WATCHERS`
    /// subscribers, so their number cannot grow the work of every alert;
    /// root still gets one.
    #[test]
    fn wheel_peers_hold_at_most_max_watchers_and_root_is_never_shut_out() {
        let hub = WatchHub::new();
        let held: Vec<_> = (0..MAX_WATCHERS)
            .map(|_| hub.subscribe(false).expect("a free slot"))
            .collect();
        assert!(hub.subscribe(false).is_none(), "every slot is taken");
        let root = hub.subscribe(true).expect("root is not counted");
        drop(held);
        assert!(hub.subscribe(false).is_some(), "the slots are free again");
        drop(root);
    }

    /// Every subscriber shares one copy of an alert.
    #[test]
    fn subscribers_share_one_copy_of_each_alert() {
        let hub = WatchHub::new();
        let a = hub.subscribe(false).unwrap();
        let b = hub.subscribe(true).unwrap();
        hub.publish(&an_alert("A1"));
        assert!(Arc::ptr_eq(&a.rx.recv().unwrap(), &b.rx.recv().unwrap()));
    }
}
