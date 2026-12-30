//! `admin_prune` and the `--pruning.full-trigger-*` triggers: one background thread that deletes
//! the dead rows of `TrieNodes` batch by batch ([`trieprune`]) while blocks are imported. It
//! keeps no progress of its own: a stop or a crash leaves whole batches, and the next prune
//! starts from the first row.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, PoisonError,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use xone_db::mdbx::Env;
use xone_sync::mdbx::trieprune;

use crate::observe::metrics;

/// Rows judged per batch: also the most one write transaction deletes.
const BATCH: usize = 2_000;
/// Rest between batches, so that the prune leaves the disk and a core to block import.
const PAUSE: Duration = Duration::from_millis(10);

#[derive(Default)]
struct Flags {
    running: AtomicBool,
    stop: AtomicBool,
}

/// The one online prune of a node. Dropping it stops a running prune and waits for it.
#[derive(Default)]
pub struct StatePrune {
    flags: Arc<Flags>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl StatePrune {
    /// Starts a prune of `env`: `starting`, `alreadyRunning`, or `disabled` while the rows are
    /// not those of a state root (snap sync or a rebuild).
    pub fn start(&self, env: Arc<Env>) -> &'static str {
        if !matches!(trieprune::ready(&env), Ok(true)) {
            return "disabled";
        }
        let mut thread = self.thread.lock().unwrap_or_else(PoisonError::into_inner);
        if self.flags.running.swap(true, Ordering::SeqCst) {
            return "alreadyRunning";
        }
        if let Some(old) = thread.take() {
            let _ = old.join();
        }
        let flags = self.flags.clone();
        let spawned = std::thread::Builder::new()
            .name("state-prune".into())
            .spawn(move || {
                metrics::PRUNING_RUNNING.store(1, Ordering::Relaxed);
                // a panic must not leave the flag set for the rest of the process
                let run = std::panic::AssertUnwindSafe(|| run(&env, &flags.stop));
                if std::panic::catch_unwind(run).is_err() {
                    eprintln!("state prune: panicked");
                    metrics::STATE_PRUNE_ERRORS.fetch_add(1, Ordering::Relaxed);
                }
                metrics::PRUNING_RUNNING.store(0, Ordering::Relaxed);
                flags.running.store(false, Ordering::SeqCst);
            });
        match spawned {
            Ok(h) => {
                *thread = Some(h);
                "starting"
            }
            Err(e) => {
                eprintln!("state prune: not started: {e}");
                metrics::STATE_PRUNE_ERRORS.fetch_add(1, Ordering::Relaxed);
                self.flags.running.store(false, Ordering::SeqCst);
                "disabled"
            }
        }
    }

    pub fn running(&self) -> bool {
        self.flags.running.load(Ordering::SeqCst)
    }
}

impl Drop for StatePrune {
    fn drop(&mut self) {
        self.flags.stop.store(true, Ordering::SeqCst);
        let thread = self.thread.get_mut();
        if let Some(t) = thread.unwrap_or_else(PoisonError::into_inner).take() {
            let _ = t.join();
        }
    }
}

fn run(env: &Env, stop: &AtomicBool) {
    let started = Instant::now();
    let (mut scanned, mut deleted, mut bytes) = (0u64, 0u64, 0u64);
    let mut from = Vec::new();
    let end = loop {
        if stop.load(Ordering::SeqCst) {
            break "stopped".to_string();
        }
        match trieprune::sweep(env, &from, BATCH) {
            Ok(s) => {
                scanned += s.scanned;
                deleted += s.deleted;
                bytes += s.bytes;
                match s.next {
                    Some(n) => from = n,
                    None => break "done".to_string(),
                }
            }
            Err(e) => {
                metrics::STATE_PRUNE_ERRORS.fetch_add(1, Ordering::Relaxed);
                break format!("aborted: {e}");
            }
        }
        std::thread::sleep(PAUSE);
    };
    let took = started.elapsed();
    metrics::PRUNING_LAST_MS.store(
        u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    metrics::PRUNING_RECLAIMED_BYTES.store(bytes, Ordering::Relaxed);
    eprintln!(
        "state prune: {end}; {scanned} trie rows scanned, {deleted} deleted, {bytes} bytes freed for reuse, {took:?}"
    );
}
