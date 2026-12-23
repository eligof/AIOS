//! What a program can keep waiting is done on a thread that can be left
//! behind.
//!
//! One thread handles every event, under the daemon's lock, and the heartbeat
//! waits for it: what it waits for, the whole computer does. The kernel
//! answers most of what the daemon asks at once, but not all of it:
//! - `/proc/<pid>/cmdline` takes the lock of the program's memory;
//! - `/proc/<pid>/stat` and the links there (`exe`, `cwd`, `fd/N`) wait for an
//!   `execve` of the program to end, which waits for that lock too;
//! - closing a socket waits for a call on it to end, and opening a terminal
//!   for one on that.
//!
//! A program makes any of these last for ever with a page of a file system of
//! its user's, whose server does not answer. Until 2026-12-23 any user could
//! stop the daemon that way.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, sync_channel, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long one errand may take. A test shares its processors with hundreds of
/// others, and may have to wait for one.
pub const PATIENCE: Duration = Duration::from_millis(if cfg!(test) { 1_000 } else { 100 });
/// How long one may take once a budget is used up.
const IN_A_HURRY: Duration = Duration::from_millis(2);
/// What costs no budget: about as long as an answer that comes at once takes.
const AT_ONCE: Duration = Duration::from_micros(100);
/// How many threads there are at most, those left behind included. With that
/// many, no errand is run until one of them comes back.
const MAX_THREADS: usize = 16;

type Errand = Box<dyn FnOnce() + Send>;

/// Threads that run errands of one kind: those left behind on another do not
/// count. `K` is what they are asked about: a process, as a rule.
pub struct Errands<K: 'static = u32> {
    /// One that waits for the next errand.
    free: Mutex<Option<Sender<Errand>>>,
    budget: &'static Mutex<Budget>,
    threads: AtomicUsize,
    /// What the threads left behind have asked about.
    owing: Mutex<BTreeSet<K>>,
}

/// A question that is open until it is answered, or nobody is there to ask it.
struct Open<K: Ord + 'static> {
    to: &'static Errands<K>,
    about: K,
    is_open: Arc<AtomicBool>,
}

impl<K: Ord + 'static> Drop for Open<K> {
    fn drop(&mut self) {
        if let Ok(mut owing) = self.to.owing.lock() {
            self.is_open.store(false, Ordering::Relaxed);
            owing.remove(&self.about);
        }
    }
}

impl<K: Ord + Clone + Send + 'static> Errands<K> {
    pub const fn new(budget: &'static Mutex<Budget>) -> Errands<K> {
        Errands {
            free: Mutex::new(None),
            budget,
            threads: AtomicUsize::new(0),
            owing: Mutex::new(BTreeSet::new()),
        }
    }

    /// What `errand` returns, or `None` when it takes longer than `patience`,
    /// or nobody is there to run it. It then goes on, and what it returns is
    /// lost: it must do no harm late.
    pub fn run<T: Send + 'static>(
        &'static self,
        patience: Duration,
        errand: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let start = Instant::now();
        let patience = self.budget.lock().ok()?.patience(patience, start)?;
        let free = self.free.lock().ok()?.take();
        let thread = free.or_else(|| self.start())?;
        let (tell, told) = sync_channel(1);
        let job = Box::new(move || {
            // Nobody listens any more when it took too long.
            let _ = tell.try_send(errand());
        });
        thread.send(job).ok()?;
        let answer = told.recv_timeout(patience).ok();
        self.budget.lock().ok()?.spend(start.elapsed());
        // One that is left behind ends once it comes back: nobody sends it on
        // another errand.
        if answer.is_some() {
            *self.free.lock().ok()? = Some(thread);
        }
        answer
    }

    /// [`Errands::run`], with [`PATIENCE`], for a question about `about`. What
    /// owes an answer is asked nothing else: it keeps one thread, not all of
    /// them.
    pub fn ask<T: Send + 'static>(
        &'static self,
        about: K,
        question: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        if self.owing.lock().ok()?.contains(&about) {
            return None;
        }
        let is_open = Arc::new(AtomicBool::new(true));
        let open = Open {
            to: self,
            about: about.clone(),
            is_open: is_open.clone(),
        };
        let answer = self.run(PATIENCE, move || {
            let answer = question();
            drop(open);
            answer
        });
        if answer.is_none() {
            let mut owing = self.owing.lock().ok()?;
            if is_open.load(Ordering::Relaxed) {
                owing.insert(about);
            }
        }
        answer
    }

    /// What owes an answer, once every thread is left behind and nothing else is
    /// asked about.
    pub fn stuck(&self) -> Option<Vec<K>> {
        let all = self.threads.load(Ordering::Relaxed) >= MAX_THREADS;
        let none_free = self.free.lock().is_ok_and(|free| free.is_none());
        let owing = self.owing.lock().ok()?;
        (all && none_free).then(|| owing.iter().cloned().collect())
    }

    fn start(&'static self) -> Option<Sender<Errand>> {
        let one_more = |n| (n < MAX_THREADS).then_some(n + 1);
        self.threads
            .try_update(Ordering::Relaxed, Ordering::Relaxed, one_more)
            .ok()?;
        let (send, errands) = channel::<Errand>();
        let started = crate::threads::start("errands", move || {
            for errand in errands {
                errand();
            }
            self.threads.fetch_sub(1, Ordering::Relaxed);
        });
        match started {
            Ok(_) => Some(send),
            Err(e) => {
                self.threads.fetch_sub(1, Ordering::Relaxed);
                eprintln!("sentineld: {e}");
                None
            }
        }
    }
}

/// How long errands may keep the daemon waiting, all of them together: `all`,
/// then each has only [`IN_A_HURRY`], and after as long again none is run. A
/// tenth of the time that passes comes back. Without it a thousand programs
/// that each take a little less than [`PATIENCE`] would hold the daemon up for
/// minutes.
pub struct Budget {
    all: Duration,
    spent: Duration,
    at: Option<Instant>,
}

impl Budget {
    pub const fn new(all: Duration) -> Budget {
        Budget {
            all,
            spent: Duration::ZERO,
            at: None,
        }
    }

    /// How much of the patience `asked` for there is; `None` for none.
    fn patience(&mut self, asked: Duration, now: Instant) -> Option<Duration> {
        let passed = self.at.map_or(Duration::ZERO, |at| now.duration_since(at));
        self.at = Some(now);
        self.spent = self.spent.saturating_sub(passed / 10);
        let left = self.all.saturating_sub(self.spent).max(IN_A_HURRY);
        (self.spent < self.all * 2).then(|| asked.min(left))
    }

    fn spend(&mut self, took: Duration) {
        self.spent += took.saturating_sub(AT_ONCE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new() -> &'static Errands {
        let budget = Box::leak(Box::new(Mutex::new(Budget::new(10 * PATIENCE))));
        Box::leak(Box::new(Errands::new(budget)))
    }

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn an_answer_is_that_errands() {
        let e = new();
        for n in 0..100 {
            assert_eq!(e.run(PATIENCE, move || n), Some(n));
        }
        assert_eq!(e.threads.load(Ordering::Relaxed), 1, "one thread did it");
    }

    /// The daemon goes on without it, and an answer that comes later is nobody's.
    #[test]
    fn one_that_takes_too_long_is_left_behind() {
        let e = new();
        let (go, wait) = channel::<()>();
        let start = Instant::now();
        let stuck = e.run(20 * MS, move || {
            let _ = wait.recv();
            "late"
        });
        assert_eq!(stuck, None);
        let took = start.elapsed();
        assert!(took >= 20 * MS && took < 5_000 * MS, "{took:?}");
        assert_eq!(e.run(PATIENCE, || "next"), Some("next"));
        go.send(()).unwrap();
        for _ in 0..100 {
            assert_eq!(e.run(PATIENCE, || "next"), Some("next"));
        }
        // It has ended by then, or soon.
        while e.threads.load(Ordering::Relaxed) > 1 {
            assert!(start.elapsed() < Duration::from_secs(10), "it never ended");
            std::thread::sleep(MS);
        }
    }

    #[test]
    fn there_are_only_so_many_threads() {
        let e = new();
        let mut gates = Vec::new();
        for n in 0..MAX_THREADS {
            assert_eq!(e.run(PATIENCE, move || n), Some(n), "{n} left behind");
            let (go, wait) = channel::<()>();
            gates.push(go);
            let stuck = e.run(MS, move || {
                let _ = wait.recv();
            });
            assert_eq!(stuck, None);
        }
        let start = Instant::now();
        assert_eq!(e.run(PATIENCE, || 1), None);
        assert!(start.elapsed() < PATIENCE, "nobody is waited for");
        drop(gates.pop());
        while e.run(PATIENCE, || 1).is_none() {
            assert!(start.elapsed() < Duration::from_secs(10), "none came back");
            std::thread::sleep(MS);
        }
    }

    /// One program that never answers would have all the threads, one question after another.
    #[test]
    fn one_that_owes_an_answer_is_asked_nothing_else() {
        let e = new();
        assert_eq!(e.ask(7, || "a"), Some("a"));
        assert_eq!(e.ask(7, || "b"), Some("b"), "it has answered");
        let (go, wait) = channel::<()>();
        let start = Instant::now();
        let stuck = e.ask(7, move || {
            let _ = wait.recv();
        });
        assert_eq!(stuck, None);
        assert!(start.elapsed() >= PATIENCE);
        let start = Instant::now();
        for _ in 0..100 {
            assert_eq!(e.ask(7, || "c"), None);
            assert_eq!(e.ask(8, || "d"), Some("d"));
        }
        assert!(start.elapsed() < PATIENCE, "and it is not waited for again");
        assert_eq!(e.threads.load(Ordering::Relaxed), 2);
        go.send(()).unwrap();
        while e.ask(7, || "e").is_none() {
            assert!(start.elapsed() < Duration::from_secs(10), "it has answered");
            std::thread::sleep(MS);
        }
    }

    /// One that is being asked by somebody else owes nothing yet.
    #[test]
    fn a_process_answers_several_at_once() {
        let e = new();
        let ask = move || (0..200).all(|n| e.ask(7, move || n) == Some(n));
        let all: Vec<_> = (0..4).map(|_| std::thread::spawn(ask)).collect();
        for one in all {
            assert!(one.join().unwrap());
        }
        assert!(e.owing.lock().unwrap().is_empty());
    }

    /// Who keeps everybody waiting is told once nobody else can be asked, and not before.
    #[test]
    fn those_that_keep_all_the_threads_are_known() {
        let e = new();
        let mut gates = Vec::new();
        for pid in 0..MAX_THREADS as u32 {
            assert_eq!(e.stuck(), None, "{pid} so far");
            // With a thread of its own it takes no patience of this test's.
            let (go, wait) = channel::<()>();
            gates.push(go);
            e.owing.lock().unwrap().insert(100 + pid);
            let stuck = e.run(MS, move || {
                let _ = wait.recv();
            });
            assert_eq!(stuck, None);
        }
        let pids: Vec<u32> = (100..100 + MAX_THREADS as u32).collect();
        assert_eq!(e.stuck(), Some(pids));
        assert_eq!(e.ask(1, || 1), None, "nobody is there to ask it");
        assert!(!e.owing.lock().unwrap().contains(&1), "so it owes nothing");
        drop(gates.pop());
        let start = Instant::now();
        while e.ask(1, || 1).is_none() {
            assert!(start.elapsed() < Duration::from_secs(10), "none came back");
            std::thread::sleep(MS);
        }
        assert_eq!(e.stuck(), None, "one is free again");
    }

    /// Those that take their time use up the time of the next.
    #[test]
    fn a_budget_that_is_used_up_keeps_errands_from_running() {
        let budget = Box::leak(Box::new(Mutex::new(Budget::new(20 * MS))));
        let e: &'static Errands = Box::leak(Box::new(Errands::new(budget)));
        let started = Arc::new(AtomicUsize::new(0));
        for _ in 0..1_000 {
            let started = started.clone();
            e.run(PATIENCE, move || {
                started.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(5 * MS);
            });
        }
        let started = started.load(Ordering::Relaxed);
        assert!((1..100).contains(&started), "{started}");
    }

    /// Each of a thousand programs answers a little before the daemon loses its patience.
    #[test]
    fn all_of_them_together_have_only_so_long() {
        let all = 5 * PATIENCE;
        let mut b = Budget::new(all);
        let mut now = Instant::now();
        let mut waited = Duration::ZERO;
        let mut asked = 0;
        for _ in 0..100_000 {
            let Some(patience) = b.patience(PATIENCE, now) else {
                continue;
            };
            let took = patience * 9 / 10;
            b.spend(took);
            asked += 1;
            waited += took;
            now += took;
        }
        assert!(waited > all && waited < 3 * all, "{waited:?}");
        assert!(
            asked > 100,
            "after the first few each had a moment: {asked}"
        );
        assert_eq!(b.patience(PATIENCE, now), None);
        // A tenth of the time brings the patience back.
        now += 5 * all;
        assert_eq!(b.patience(PATIENCE, now), Some(IN_A_HURRY));
        now += 20 * all;
        for _ in 0..100_000 {
            assert_eq!(b.patience(PATIENCE, now), Some(PATIENCE));
            // What is told at once costs nothing.
            b.spend(AT_ONCE);
        }
        assert_eq!(b.patience(MS, now), Some(MS), "no more than was asked for");
    }
}
