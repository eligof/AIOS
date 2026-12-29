//! The AIOS Sentinel daemon (spec §6–§10, §12–§13).
//!
//! Every effect on the kernel goes through the [`kernel::Kernel`] trait, so the
//! whole dispatch path is unit-testable on the host without root.

/// `eprintln!` that cannot panic (S5 §3.7). std's panics when the write
/// fails -- `EPIPE` once journald's stream socket is gone -- and a panic
/// ends the daemon (`threads::exit_on_panic`). Defined before the modules,
/// so it shadows std's in every one of them; `main.rs` imports it.
#[macro_export]
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr(), $($arg)*);
    }};
}

pub mod action;
pub mod alert;
pub mod context;
pub mod daemon;
pub mod dns;
pub mod engine;
pub mod errands;
pub mod handover;
pub mod heartbeat;
pub mod kernel;
pub mod lifecycle;
pub mod loader;
pub mod lockdown;
pub mod pinwatch;
pub mod plan;
pub mod proc;
pub mod repeats;
pub mod report;
pub mod resolve;
pub mod room;
pub mod rundir;
pub mod sockdestroy;
pub mod status;
pub mod table;
pub mod threads;
pub mod varlink;
pub mod watch;

/// The most events one batch takes before the drain releases the daemon
/// lock (S5 §2.6).
pub const BATCH_EVENTS: usize = 256;
/// The longest a batch holds the lock: a new event is taken only while less
/// than this has passed (the first one always is).
pub const BATCH_NS: u64 = 10_000_000;

/// One ring record (S5 §3.2): an event from `EVENTS`, or an exec commit from
/// `COMMITS`. One at a time: the size gap does not matter.
#[allow(clippy::large_enum_variant)]
pub enum Record {
    Event(sentinel_common::wire::RawEvent),
    Commit(sentinel_common::wire::ExecCommit),
}

/// The two rings' next records, read ahead one each, so they are handled in
/// the order the kernel stamped them (S5 §3.2). An exec's commit must come
/// before the events its new image raises -- a connect, an open, a guard
/// refusal -- or those would be resolved against the pre-exec image and
/// miss an `exe` rule; and an exit must come after it. On equal stamps the
/// `EVENTS` record goes first. A commit storm cannot crowd a kernel-rule
/// or guard record out (each ring has its own space) and delays one by at
/// most the older commits `COMMITS` holds.
#[derive(Default)]
pub struct Heads {
    event: Option<sentinel_common::wire::RawEvent>,
    commit: Option<sentinel_common::wire::ExecCommit>,
}

impl Heads {
    /// The older of the two rings' next records; `None` when both are empty.
    pub fn next(
        &mut self,
        event: impl FnOnce() -> Option<sentinel_common::wire::RawEvent>,
        commit: impl FnOnce() -> Option<sentinel_common::wire::ExecCommit>,
    ) -> Option<Record> {
        if self.event.is_none() {
            self.event = event();
        }
        if self.commit.is_none() {
            self.commit = commit();
        }
        let commit_first = match (&self.event, &self.commit) {
            (Some(e), Some(c)) => c.hdr.ts_ns < e.hdr.ts_ns,
            (None, Some(_)) => true,
            _ => false,
        };
        if commit_first {
            self.commit.take().map(Record::Commit)
        } else {
            self.event.take().map(Record::Event)
        }
    }
}

/// The most `EVENTS` records one look-ahead holds (code scanning alert
/// #81): what the 8 MiB ring takes, about 13 600, and a little more.
pub const MAX_LOOK_AHEAD: usize = 16_384;

/// The rings as the drain reads them: [`Heads`], behind the `EVENTS`
/// records an action has looked ahead at (code scanning alert #81). Those
/// were taken out of the ring and are handed out first, in their order, so
/// a look-ahead loses and reorders nothing.
pub struct Feed<E, C> {
    heads: Heads,
    ahead: std::collections::VecDeque<sentinel_common::wire::RawEvent>,
    event: E,
    commit: C,
}

impl<E, C> Feed<E, C>
where
    E: FnMut() -> Option<sentinel_common::wire::RawEvent>,
    C: FnMut() -> Option<sentinel_common::wire::ExecCommit>,
{
    /// A feed over the `EVENTS` ring's `event` and the `COMMITS` ring's
    /// `commit`.
    pub fn new(event: E, commit: C) -> Feed<E, C> {
        Feed {
            heads: Heads::default(),
            ahead: std::collections::VecDeque::new(),
            event,
            commit,
        }
    }

    /// The next record, in the kernel's stamp order.
    pub fn next_record(&mut self) -> Option<Record> {
        let (ahead, event) = (&mut self.ahead, &mut self.event);
        let r = self
            .heads
            .next(|| ahead.pop_front().or_else(event), &mut self.commit);
        if self.ahead.is_empty() && self.ahead.capacity() > 64 {
            // A look-ahead in a flood held thousands; give them back.
            self.ahead = std::collections::VecDeque::new();
        }
        r
    }

    /// Whether a look-ahead holds records not handed out yet.
    pub fn has_ahead(&self) -> bool {
        !self.ahead.is_empty()
    }

    /// Every fork queued behind the record being handled, oldest first. The
    /// `EVENTS` records stamped up to `until_ns` (`CLOCK_MONOTONIC`, the
    /// kernel's stamp) are taken out of the ring -- at most
    /// [`MAX_LOOK_AHEAD`] -- and kept to be handed out next.
    pub fn forks_ahead(&mut self, until_ns: u64) -> Vec<action::Fork> {
        while self.ahead.len() < MAX_LOOK_AHEAD
            && !self.ahead.back().is_some_and(|e| e.hdr.ts_ns > until_ns)
        {
            match (self.event)() {
                Some(e) => self.ahead.push_back(e),
                None => break,
            }
        }
        self.heads
            .event
            .iter()
            .chain(self.ahead.iter())
            .filter_map(fork_of)
            .collect()
    }
}

/// The fork an `EVENTS` record reports, if it is one.
fn fork_of(ev: &sentinel_common::wire::RawEvent) -> Option<action::Fork> {
    if ev.hdr.kind != sentinel_common::event::EventKind::Fork as u8 {
        return None;
    }
    // SAFETY: the kernel writes the proc_ variant for a fork.
    let p = unsafe { ev.payload.proc_ };
    if p.child_pid == 0 {
        // The child's tgid could not be read: no pid to take.
        return None;
    }
    Some(action::Fork {
        parent: ev.hdr.pid,
        child: p.child_pid,
        ts_ns: ev.hdr.ts_ns,
        cgroup_id: ev.hdr.cgroup_id,
    })
}

/// Take one batch: records from `next` until it has none, [`BATCH_EVENTS`]
/// were taken, or `elapsed_ns` reached [`BATCH_NS`]; each goes to `each`.
/// Returns how many it took.
pub fn take_batch<T>(
    mut next: impl FnMut() -> Option<T>,
    elapsed_ns: impl Fn() -> u64,
    mut each: impl FnMut(&T),
) -> usize {
    let mut n = 0;
    while n < BATCH_EVENTS && (n == 0 || elapsed_ns() < BATCH_NS) {
        let Some(ev) = next() else {
            break;
        };
        each(&ev);
        n += 1;
    }
    n
}

/// The debug-only wedge trigger (see [`drain`]): once `on` exists, never
/// return -- iterate no more and hold no lock, as a wedged daemon would.
fn wedge_if(on: Option<&std::path::Path>) {
    if on.is_some_and(std::path::Path::exists) {
        eprintln!("sentineld: test wedge: the drain stops");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
}

/// An `EVENTS` item as an event: exactly a `RawEvent`'s length, and not a
/// commit's kind, which only `COMMITS` carries (S5 §3.2).
pub fn event_from(item: &[u8]) -> Option<sentinel_common::wire::RawEvent> {
    use sentinel_common::wire::RawEvent;
    if item.len() != core::mem::size_of::<RawEvent>()
        || item[0] == sentinel_common::event::EventKind::ExecCommit as u8
    {
        return None;
    }
    // SAFETY: length checked above; RawEvent is repr(C) plain data and a
    // ring item is not necessarily aligned.
    Some(unsafe { core::ptr::read_unaligned(item.as_ptr() as *const RawEvent) })
}

/// A `COMMITS` item as an exec commit: exactly an `ExecCommit`'s length and
/// kind (S5 §3.2).
pub fn commit_from(item: &[u8]) -> Option<sentinel_common::wire::ExecCommit> {
    use sentinel_common::wire::ExecCommit;
    if item.len() != core::mem::size_of::<ExecCommit>()
        || item[0] != sentinel_common::event::EventKind::ExecCommit as u8
    {
        return None;
    }
    // SAFETY: length checked above; ExecCommit is repr(C) plain data and a
    // ring item is not necessarily aligned.
    Some(unsafe { core::ptr::read_unaligned(item.as_ptr() as *const ExecCommit) })
}

/// The next whole event in the ring; an item that is no event is skipped.
fn next_event(
    ring: &mut aya::maps::RingBuf<aya::maps::MapData>,
) -> Option<sentinel_common::wire::RawEvent> {
    loop {
        let item = ring.next()?;
        if let Some(ev) = event_from(&item) {
            return Some(ev);
        }
    }
}

/// The next whole exec commit in its ring; an item that is no commit is
/// skipped.
fn next_commit(
    ring: &mut aya::maps::RingBuf<aya::maps::MapData>,
) -> Option<sentinel_common::wire::ExecCommit> {
    loop {
        let item = ring.next()?;
        if let Some(c) = commit_from(&item) {
            return Some(c);
        }
    }
}

/// How often lost records are looked for while the rings never run empty: a
/// flood is when they are lost.
const CHECK_DROPS_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// Drain the `EVENTS` ring until `stop`. Blocks in `poll` on the ring fd, so
/// an idle daemon costs nothing (spec §13: under 1 % of one core). `commits`
/// is the exec-commit ring (S5 §3.2), polled with `ring`; the two are merged
/// in the kernel's stamp order ([`Heads`]). Takes the
/// daemon and kernel locks once per batch and hands them over between
/// batches (S5 §2.6); `progress` counts every iteration, for the
/// heartbeat's gate. `wedge_on` is a debug-only test trigger (`None` in a
/// release build): when that path appears the drain stops iterating,
/// holding no lock, as a wedged daemon would -- seen before every batch, so
/// a backlog left by a flood does not put it off. A poisoned lock -- a thread
/// panicked holding the daemon, which the panic hook should already have
/// prevented -- ends the daemon ([`threads::fatal`]), for systemd to restart.
#[allow(clippy::too_many_arguments)]
pub fn drain(
    ring: &mut aya::maps::RingBuf<aya::maps::MapData>,
    mut commits: Option<&mut aya::maps::RingBuf<aya::maps::MapData>>,
    daemon: std::sync::Arc<std::sync::Mutex<daemon::Daemon>>,
    kernel: std::sync::Arc<std::sync::Mutex<Box<dyn kernel::Kernel>>>,
    handover: std::sync::Arc<handover::Handover>,
    progress: std::sync::Arc<std::sync::atomic::AtomicU64>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    wedge_on: Option<std::path::PathBuf>,
) {
    use std::os::fd::AsRawFd;
    use std::sync::atomic::Ordering;

    const POISONED: &str = "the daemon's state is poisoned";
    let fd = ring.as_raw_fd();
    let commits_fd = commits.as_ref().map_or(-1, |c| c.as_raw_fd());
    let feed = std::cell::RefCell::new(Feed::new(
        || next_event(ring),
        || commits.as_deref_mut().and_then(next_commit),
    ));
    if let Ok(mut d) = daemon.lock() {
        d.progress = Some(progress.clone());
    }
    let mut quiet_rounds = 0u32;
    let mut checked = std::time::Instant::now();
    while !stop.load(Ordering::Relaxed) {
        wedge_if(wedge_on.as_deref());
        let mut pfd = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: commits_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: pfd is a valid two-element pollfd array (a negative fd is
        // ignored); the 250 ms timeout is what lets `stop` be noticed while
        // the rings stay quiet.
        let rc = unsafe { libc::poll(pfd.as_mut_ptr(), 2, 250) };
        progress.fetch_add(1, Ordering::Relaxed);
        if rc < 0 {
            continue;
        }
        // Batches until the ring is empty; none after a quiet poll, so an
        // idle daemon does not take the locks.
        let mut more = rc > 0 || feed.borrow().has_ahead();
        while more {
            wedge_if(wedge_on.as_deref());
            handover.yield_to_waiters();
            let n = {
                let (Ok(mut d), Ok(mut k)) = (daemon.lock(), kernel.lock()) else {
                    threads::fatal(POISONED);
                };
                let t0 = std::time::Instant::now();
                if checked.elapsed() >= CHECK_DROPS_EVERY {
                    checked = t0;
                    d.check_drops(k.as_mut());
                }
                // An action looks at the forks queued behind its record
                // (code scanning alert #81); `next_record` hands them out
                // after.
                take_batch(
                    || feed.borrow_mut().next_record(),
                    || t0.elapsed().as_nanos() as u64,
                    |r| {
                        d.on_record_with(r, k.as_mut(), &mut || {
                            feed.borrow_mut().forks_ahead(heartbeat::monotonic_ns())
                        });
                        // A freeze may have taken a while; two in one batch
                        // are no standstill.
                        progress.fetch_add(1, Ordering::Relaxed);
                    },
                )
            };
            progress.fetch_add(1, Ordering::Relaxed);
            more = n > 0;
        }
        // The rings are empty: what the table does not know now, no record
        // tells. A freeze may have missed something that makes no events.
        {
            let (Ok(mut d), Ok(mut k)) = (daemon.lock(), kernel.lock()) else {
                threads::fatal(POISONED);
            };
            if d.has_fresh_quarantines() {
                let mut ahead = || feed.borrow_mut().forks_ahead(heartbeat::monotonic_ns());
                d.look_after_quarantines(k.as_mut(), &mut ahead, true);
            }
        }
        quiet_rounds += 1;
        // Roughly every 4 s of polling.
        if quiet_rounds >= 16 {
            quiet_rounds = 0;
            checked = std::time::Instant::now();
            handover.yield_to_waiters();
            let (Ok(mut d), Ok(mut k)) = (daemon.lock(), kernel.lock()) else {
                threads::fatal(POISONED);
            };
            d.check_drops(k.as_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::wire::RawEvent;
    use std::cell::Cell;

    fn ev() -> RawEvent {
        // SAFETY: RawEvent is plain data; all-zero is a valid value.
        unsafe { std::mem::zeroed() }
    }

    #[test]
    fn a_batch_stops_at_256_events() {
        let mut left = 300;
        let mut seen = 0;
        let n = take_batch(
            || {
                (left > 0).then(|| {
                    left -= 1;
                    ev()
                })
            },
            || 0,
            |_| seen += 1,
        );
        assert_eq!((n, seen), (BATCH_EVENTS, BATCH_EVENTS));
        assert_eq!(
            left,
            300 - BATCH_EVENTS,
            "the rest waits for the next batch"
        );
    }

    #[test]
    fn a_batch_stops_once_10_ms_have_passed() {
        let clock = Cell::new(0u64);
        let n = take_batch(
            || Some(ev()),
            || clock.get(),
            |_| clock.set(clock.get() + 4_000_000),
        );
        assert_eq!(
            n, 3,
            "4 ms an event: the third ends at 12 ms, past the 10 ms bound"
        );
    }

    #[test]
    fn a_slow_first_event_is_still_one_batch() {
        let clock = Cell::new(0u64);
        let n = take_batch(|| Some(ev()), || clock.get(), |_| clock.set(50_000_000));
        assert_eq!(n, 1);
    }

    #[test]
    fn an_empty_ring_is_an_empty_batch() {
        assert_eq!(
            take_batch(|| None::<RawEvent>, || 0, |_| panic!("no event")),
            0
        );
    }

    #[test]
    fn eprintln_survives_a_stderr_whose_reader_is_gone() {
        // fd 2 becomes a pipe with no reader: std's eprintln! would panic
        // with EPIPE (Rust's runtime ignores SIGPIPE). Restored afterwards.
        let mut fds = [0; 2];
        // SAFETY: plain fd syscalls on fds this test owns; fd 2 is put back.
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            libc::close(fds[0]);
            let saved = libc::dup(2);
            libc::dup2(fds[1], 2);
            crate::eprintln!("sentineld: this line goes nowhere");
            libc::dup2(saved, 2);
            libc::close(saved);
            libc::close(fds[1]);
        }
    }

    fn commit_at(ts_ns: u64) -> sentinel_common::wire::ExecCommit {
        // SAFETY: plain data; all-zero is a valid value.
        let mut c: sentinel_common::wire::ExecCommit = unsafe { std::mem::zeroed() };
        c.hdr.ts_ns = ts_ns;
        c
    }

    fn event_at(ts_ns: u64) -> RawEvent {
        let mut e = ev();
        e.hdr.ts_ns = ts_ns;
        e
    }

    /// The order a batch takes `events` and `commits` in, as (ring, stamp).
    fn merged(
        mut events: Vec<RawEvent>,
        mut commits: Vec<sentinel_common::wire::ExecCommit>,
    ) -> Vec<(char, u64)> {
        events.reverse();
        commits.reverse();
        let mut heads = Heads::default();
        let mut order = Vec::new();
        take_batch(
            || heads.next(|| events.pop(), || commits.pop()),
            || 0,
            |r| {
                order.push(match r {
                    Record::Event(e) => ('e', e.hdr.ts_ns),
                    Record::Commit(c) => ('c', c.hdr.ts_ns),
                })
            },
        );
        order
    }

    #[test]
    fn a_batch_takes_the_rings_in_the_kernels_stamp_order() {
        // A fork, the child's commit, then its connect and its exit: the
        // commit lands between them, though it sits on another ring.
        let order = merged(
            vec![event_at(10), event_at(30), event_at(40)],
            vec![commit_at(20)],
        );
        assert_eq!(order, vec![('e', 10), ('c', 20), ('e', 30), ('e', 40)]);
    }

    #[test]
    fn on_equal_stamps_the_events_ring_goes_first() {
        let order = merged(vec![event_at(5), event_at(5)], vec![commit_at(5)]);
        assert_eq!(order, vec![('e', 5), ('e', 5), ('c', 5)]);
    }

    #[test]
    fn a_record_read_ahead_is_never_left_behind() {
        // Each ring runs dry in turn; what was read ahead still comes out.
        let order = merged(vec![event_at(1)], vec![commit_at(2), commit_at(3)]);
        assert_eq!(order, vec![('e', 1), ('c', 2), ('c', 3)]);
        let order = merged(vec![event_at(9)], vec![]);
        assert_eq!(order, vec![('e', 9)]);
    }

    fn fork_at(ts_ns: u64, parent: u32, child: u32) -> RawEvent {
        let mut e = event_at(ts_ns);
        e.hdr.kind = sentinel_common::event::EventKind::Fork as u8;
        e.hdr.pid = parent;
        e.hdr.cgroup_id = 77;
        e.payload = sentinel_common::wire::EventPayload {
            proc_: sentinel_common::wire::ProcPayload {
                child_pid: child,
                exit_code: 0,
            },
        };
        e
    }

    /// A feed over `events` and `commits`, with a count of the events taken
    /// out of the `EVENTS` ring so far.
    #[allow(clippy::type_complexity)]
    fn feed(
        events: Vec<RawEvent>,
        commits: Vec<sentinel_common::wire::ExecCommit>,
        taken: &Cell<usize>,
    ) -> Feed<
        impl FnMut() -> Option<RawEvent> + '_,
        impl FnMut() -> Option<sentinel_common::wire::ExecCommit>,
    > {
        let mut events = std::collections::VecDeque::from(events);
        let mut commits = std::collections::VecDeque::from(commits);
        Feed::new(
            move || {
                let e = events.pop_front();
                taken.set(taken.get() + e.is_some() as usize);
                e
            },
            move || commits.pop_front(),
        )
    }

    fn stamp(r: Record) -> (char, u64) {
        match r {
            Record::Event(e) => ('e', e.hdr.ts_ns),
            Record::Commit(c) => ('c', c.hdr.ts_ns),
        }
    }

    /// Code scanning alert #81: an action sees the forks queued behind its
    /// record, and the records it looked at still come out next, in the
    /// kernel's order, commits merged in as before: nothing lost, nothing
    /// handled twice.
    #[test]
    fn a_look_ahead_shows_the_queued_forks_and_loses_nothing() {
        let taken = Cell::new(0);
        let mut f = feed(
            vec![
                event_at(1),
                fork_at(2, 200, 300),
                event_at(4),
                fork_at(5, 300, 301),
            ],
            vec![commit_at(3)],
            &taken,
        );
        assert_eq!(f.next_record().map(stamp), Some(('e', 1)));
        let forks = f.forks_ahead(u64::MAX);
        assert_eq!(
            forks,
            vec![
                action::Fork {
                    parent: 200,
                    child: 300,
                    ts_ns: 2,
                    cgroup_id: 77
                },
                action::Fork {
                    parent: 300,
                    child: 301,
                    ts_ns: 5,
                    cgroup_id: 77
                },
            ]
        );
        assert_eq!(
            f.forks_ahead(u64::MAX),
            forks,
            "a second look sees the same"
        );
        let rest: Vec<_> = std::iter::from_fn(|| f.next_record()).map(stamp).collect();
        assert_eq!(rest, vec![('e', 2), ('c', 3), ('e', 4), ('e', 5)]);
    }

    /// A look-ahead takes the records stamped up to its moment, not a
    /// flood that keeps coming after it.
    #[test]
    fn a_look_ahead_stops_past_its_moment() {
        let taken = Cell::new(0);
        let mut f = feed(
            vec![
                fork_at(2, 1, 2),
                fork_at(3, 1, 3),
                fork_at(9, 1, 9),
                event_at(10),
            ],
            vec![],
            &taken,
        );
        let forks = f.forks_ahead(3);
        assert_eq!(
            forks.iter().map(|f| f.child).collect::<Vec<_>>(),
            vec![2, 3, 9]
        );
        assert_eq!(taken.get(), 3, "the first record past the moment ends it");
        let rest: Vec<_> = std::iter::from_fn(|| f.next_record()).map(stamp).collect();
        assert_eq!(rest.len(), 4);
    }

    /// A look-ahead holds at most `MAX_LOOK_AHEAD` records.
    #[test]
    fn a_look_ahead_is_bounded() {
        let taken = Cell::new(0);
        let many = (0..MAX_LOOK_AHEAD as u64 + 10).map(event_at).collect();
        let mut f = feed(many, vec![], &taken);
        f.forks_ahead(u64::MAX);
        assert_eq!(taken.get(), MAX_LOOK_AHEAD);
        assert_eq!(
            std::iter::from_fn(|| f.next_record()).count(),
            MAX_LOOK_AHEAD + 10
        );
    }

    #[test]
    fn a_ring_item_is_read_only_at_its_records_length_and_kind() {
        use sentinel_common::event::EventKind;
        use sentinel_common::wire::ExecCommit;
        // SAFETY: plain data; all-zero is a valid value.
        let mut c: ExecCommit = unsafe { std::mem::zeroed() };
        c.hdr.kind = EventKind::ExecCommit as u8;
        // SAFETY: reading a POD value's bytes.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                &c as *const ExecCommit as *const u8,
                std::mem::size_of::<ExecCommit>(),
            )
        }
        .to_vec();
        assert!(commit_from(&bytes).is_some());
        assert!(commit_from(&bytes[..bytes.len() - 8]).is_none(), "short");
        let mut long = bytes.clone();
        long.extend_from_slice(&[0; 8]);
        assert!(commit_from(&long).is_none(), "not a commit's length");
        let mut other = bytes.clone();
        other[0] = EventKind::Exec as u8;
        assert!(commit_from(&other).is_none(), "not a commit's kind");

        let mut e = ev();
        e.hdr.kind = EventKind::Exec as u8;
        // SAFETY: reading a POD value's bytes.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                &e as *const RawEvent as *const u8,
                std::mem::size_of::<RawEvent>(),
            )
        }
        .to_vec();
        assert!(event_from(&bytes).is_some());
        assert!(event_from(&bytes[..bytes.len() - 8]).is_none(), "short");
        let mut forged = bytes.clone();
        forged[0] = EventKind::ExecCommit as u8;
        assert!(event_from(&forged).is_none(), "a commit's kind on EVENTS");
    }
}
