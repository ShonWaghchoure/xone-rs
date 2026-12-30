//! A liveness watchdog that survives a deadlock. Off unless systemd sets
//! `WATCHDOG_USEC` (the unit has `WatchdogSec=`). A plain thread sends `WATCHDOG=1` every half
//! interval, but only while the node shows progress: the head moved or the Engine API answered
//! within [`super::stall::limit_secs`]. It reads the history with `try_read`, so a lock held for
//! ever never parks it. On the first missed ping it logs every thread's kernel state, then stops
//! pinging and systemd kills the unit.
//!
//! Two deliberate limits. During the initial sync (`!initial_sync_done()`) it always pings, as
//! the stall task stays quiet then: snap sync moves state, not the head, and a node with no peer
//! yet shows no progress. After it, a chain that halts with no fault in this process (lost
//! quorum, a down consensus client) also counts as no progress, so the unit restarts every
//! limit + `WatchdogSec=`. That is the intended trade; set `WatchdogSec=` well above the
//! longest halt the fleet should ride out.

use std::{
    os::unix::net::UnixDatagram,
    sync::{atomic::Ordering::Relaxed, Arc},
    time::{Duration, Instant},
};

use super::stats::NodeStats;

/// What shows progress: head number and Engine API call time.
pub type Signal = (u64, u64);

/// Pure progress check: the signal must change at least once in `limit`.
pub struct Liveness {
    last: Option<Signal>,
    moved: Instant,
    limit: Duration,
}

impl Liveness {
    pub fn new(now: Instant, limit: Duration) -> Self {
        Self {
            last: None,
            moved: now,
            limit,
        }
    }

    /// True while the node is alive. `None` (the history lock could not be taken) is no news,
    /// not progress. `syncing` (initial sync not done) is always alive and restarts the clock.
    pub fn check(&mut self, now: Instant, sig: Option<Signal>, syncing: bool) -> bool {
        if syncing {
            self.moved = now;
            return true;
        }
        if sig.is_some() && sig != self.last {
            self.last = sig;
            self.moved = now;
        }
        now.saturating_duration_since(self.moved) <= self.limit
    }
}

/// `WATCHDOG_USEC` as a duration; `None` when unset, not a number or zero. `WATCHDOG_PID`, when
/// set, must be this process.
pub fn interval(usec: Option<&str>, pid: Option<&str>) -> Option<Duration> {
    if pid.is_some_and(|p| p.parse() != Ok(std::process::id())) {
        return None;
    }
    let u: u64 = usec?.parse().ok()?;
    (u > 0).then(|| Duration::from_micros(u))
}

fn notify(path: &str, msg: &str) {
    let Ok(s) = UnixDatagram::unbound() else {
        return;
    };
    let _ = match path.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name)
                .and_then(|a| s.send_to_addr(msg.as_bytes(), &a))
        }
        #[cfg(not(target_os = "linux"))]
        Some(_) => return,
        None => s.send_to(msg.as_bytes(), path),
    };
}

/// Kernel state of every thread (name, syscall, wchan, stack when readable). Best effort:
/// `stack` needs privileges.
fn dump_threads() -> String {
    let mut out = String::new();
    let Ok(dir) = std::fs::read_dir("/proc/self/task") else {
        return out;
    };
    for t in dir.flatten() {
        let p = t.path();
        let rd = |f: &str| {
            std::fs::read_to_string(p.join(f))
                .unwrap_or_default()
                .trim()
                .replace('\n', " | ")
        };
        out += &format!(
            "\n  tid {} {}: wchan {} syscall {} stack {}",
            t.file_name().to_string_lossy(),
            rd("comm"),
            rd("wchan"),
            rd("syscall"),
            rd("stack")
        );
    }
    out
}

/// Set once the follower's watchdog thread runs. The early cover below stops at its next tick.
static FOLLOWER_WATCHDOG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Pings systemd from before snap sync until the follower's watchdog runs.
///
/// Snap sync runs in `main` before `services::build`, and the follower's watchdog starts only
/// inside `services::build`. Without this cover a unit with `WatchdogSec=` kills a cold snap
/// sync that is still downloading, five minutes after the start.
///
/// The cover pings on every tick, without a progress check. The follower's watchdog does the
/// same while the initial sync is not done, and for the same reason: before a pivot is chosen a
/// snap sync can wait up to 15 minutes for a usable peer, a pivot move or a wait for peers can
/// take minutes without a stored row, and the progress gauge is idle again while the install
/// finishes and the follower opens the store. A progress check on that gauge would stop the
/// pings during healthy waits.
pub struct EarlyCover {
    done: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl EarlyCover {
    /// Whether this cover started a thread. False when the unit asks for no watchdog.
    pub fn is_running(&self) -> bool {
        self.thread.is_some()
    }
}

impl Drop for EarlyCover {
    fn drop(&mut self) {
        // Waking the thread ends the pings, and the join ends the thread, before the guard returns.
        self.done.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Start the early cover when the unit asks for a watchdog. Drop the guard once the services
/// are built: if the follower's watchdog did not start (the build failed), the pings end there.
pub fn cover_before_services() -> EarlyCover {
    FOLLOWER_WATCHDOG.store(false, Relaxed);
    SNAP_WORK_BEGAN.store(false, Relaxed);
    let none = EarlyCover {
        done: None,
        thread: None,
    };
    let Some(iv) = interval(
        std::env::var("WATCHDOG_USEC").ok().as_deref(),
        std::env::var("WATCHDOG_PID").ok().as_deref(),
    ) else {
        return none;
    };
    let Ok(sock) = std::env::var("NOTIFY_SOCKET") else {
        return none;
    };
    begin_early_cover(sock, iv)
}

fn begin_early_cover(sock: String, iv: Duration) -> EarlyCover {
    let mut guard = EarlyCover {
        done: None,
        thread: None,
    };
    notify(&sock, "WATCHDOG=1");
    let (done, rx) = std::sync::mpsc::channel::<()>();
    let tick = (iv / 2).max(Duration::from_millis(1));
    let spawned = std::thread::Builder::new()
        .name("snap-watchdog".into())
        .spawn(move || loop {
            if FOLLOWER_WATCHDOG.load(Relaxed) {
                break;
            }
            match rx.recv_timeout(tick) {
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if FOLLOWER_WATCHDOG.load(Relaxed) {
                        break;
                    }
                    notify(&sock, "WATCHDOG=1");
                }
                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        });
    match spawned {
        Ok(t) => {
            guard.done = Some(done);
            guard.thread = Some(t);
        }
        Err(e) => {
            tracing::warn!(target: "chain", "watchdog: cannot feed systemd before the services start: {e}");
        }
    }
    guard
}

/// Time allowed for the one compaction at a clean stop. Ordinary stops keep the unit's timeout.
pub(crate) const COMPACT_STOP_SECS: u64 = 15 * 60;

pub(crate) struct CompactionStop {
    done: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for CompactionStop {
    fn drop(&mut self) {
        // Waking the thread ends the pings before the guard returns.
        self.done.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub(crate) fn extend_compaction_stop() -> Option<CompactionStop> {
    let Ok(sock) = std::env::var("NOTIFY_SOCKET") else {
        return None;
    };
    let iv = interval(
        std::env::var("WATCHDOG_USEC").ok().as_deref(),
        std::env::var("WATCHDOG_PID").ok().as_deref(),
    );
    Some(begin_compaction_stop(
        sock,
        iv,
        Duration::from_secs(COMPACT_STOP_SECS),
    ))
}

/// The chain head no longer moves during a clean stop, so the ordinary watchdog may stop
/// pinging. Feed systemd separately while this compaction runs, for no longer than the
/// requested stop extension.
fn begin_compaction_stop(sock: String, iv: Option<Duration>, bound: Duration) -> CompactionStop {
    let mut guard = CompactionStop {
        done: None,
        thread: None,
    };
    extend_compaction_stop_to(&sock);
    let Some(iv) = iv else {
        return guard;
    };
    let began = Instant::now();
    notify(&sock, "WATCHDOG=1");
    let (done, rx) = std::sync::mpsc::channel::<()>();
    let tick = (iv / 2).max(Duration::from_millis(1));
    let spawned = std::thread::Builder::new()
        .name("compact-watchdog".into())
        .spawn(move || loop {
            let left = bound.saturating_sub(began.elapsed());
            if left.is_zero() {
                break;
            }
            match rx.recv_timeout(tick.min(left)) {
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if began.elapsed() >= bound {
                        break;
                    }
                    notify(&sock, "WATCHDOG=1");
                }
                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        });
    match spawned {
        Ok(t) => {
            guard.done = Some(done);
            guard.thread = Some(t);
        }
        Err(e) => {
            tracing::warn!(target: "chain", "watchdog: cannot feed systemd during compaction: {e}");
        }
    }
    guard
}

/// Operators of containers and units without a notification socket must set their own stop grace.
pub(crate) fn note_compaction_stop_grace(enabled: bool) {
    if enabled && std::env::var_os("NOTIFY_SOCKET").is_none() {
        eprintln!(
            "db: --db.autocompact is on without a service notification socket; allow 15 minutes in the service or container stop timeout"
        );
    }
}

pub(crate) fn extend_compaction_stop_to(sock: &str) {
    notify(
        sock,
        &format!("EXTEND_TIMEOUT_USEC={}", COMPACT_STOP_SECS * 1_000_000),
    );
}

fn signal(stats: &NodeStats) -> Option<Signal> {
    let core = &stats.core;
    let head = core.hist.inner.try_read().ok()?.tip().header.number;
    Some((head, core.engine_tallies.last_call.load(Relaxed)))
}

/// Serializes short reads of the node by the watchdog with the clean stop, so a read that
/// began before the node was dropped has released the store before compaction starts.
static READ: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn read_weak<T, R>(weak: &std::sync::Weak<T>, f: impl FnOnce(&T) -> R) -> Option<R> {
    let _read = READ.lock().unwrap_or_else(|e| e.into_inner());
    let value = weak.upgrade()?;
    Some(f(&value))
}

/// Waits for an in-flight watchdog read to release its temporary reference to the node.
pub(crate) fn wait_for_read() {
    let _read = READ.lock().unwrap_or_else(|e| e.into_inner());
}

/// Start the watchdog thread when the unit asks for it.
pub fn spawn(stats: Arc<NodeStats>, period_secs: u64) {
    let Some(iv) = interval(
        std::env::var("WATCHDOG_USEC").ok().as_deref(),
        std::env::var("WATCHDOG_PID").ok().as_deref(),
    ) else {
        return;
    };
    let limit = Duration::from_secs(super::stall::limit_secs(period_secs));
    let Ok(sock) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    // The watchdog must not keep the node or its datadir lock alive after the services stop.
    let weak = Arc::downgrade(&stats);
    let weak2 = weak.clone();
    // Read only the latch: initial_sync_done() can block on the chain lock and peers mutex.
    // The stall watcher (stall.rs) sets the latch.
    let started = run_thread(
        iv,
        limit,
        sock,
        move || read_weak(&weak, signal).flatten(),
        move || read_weak(&weak2, |s| !s.initial_sync.load(Relaxed)).unwrap_or(false),
    );
    // The follower's watchdog is running: the early cover stops at its next tick. If its
    // thread did not start, the cover stays until it is dropped after the build.
    note_follower_watchdog(started);
}

/// Record whether the follower's watchdog thread started.
fn note_follower_watchdog(started: bool) {
    if started {
        FOLLOWER_WATCHDOG.store(true, Relaxed);
    }
}

/// Set by snap sync when it begins real work on an empty datadir.
static SNAP_WORK_BEGAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Called by snap sync once it has decided to fill this datadir, after its own checks.
pub fn note_snap_work_began() {
    SNAP_WORK_BEGAN.store(true, Relaxed);
}

/// Whether snap sync began real work in this process.
pub fn snap_work_began() -> bool {
    SNAP_WORK_BEGAN.load(Relaxed)
}

fn run_thread(
    iv: Duration,
    limit: Duration,
    sock: String,
    signal: impl Fn() -> Option<Signal> + Send + 'static,
    syncing: impl Fn() -> bool + Send + 'static,
) -> bool {
    std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(move || {
            let mut l = Liveness::new(Instant::now(), limit);
            let mut dumped = false;
            loop {
                if l.check(Instant::now(), signal(), syncing()) {
                    dumped = false;
                    notify(&sock, "WATCHDOG=1");
                } else if !dumped {
                    dumped = true;
                    tracing::error!(target: "chain", "watchdog: no progress for {} s, no longer notifying systemd; threads:{}", limit.as_secs(), dump_threads());
                }
                std::thread::sleep(iv / 2);
            }
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pings_only_while_the_signal_moves() {
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        let mut l = Liveness::new(t0, Duration::from_secs(60));
        assert!(l.check(s(10), Some((1, 0)), false));
        // same signal: alive until the limit, then not
        assert!(l.check(s(70), Some((1, 0)), false));
        assert!(!l.check(s(71), Some((1, 0)), false));
        // a lock that cannot be read is no progress either
        assert!(!l.check(s(100), None, false));
        // the head moves: alive again
        assert!(l.check(s(101), Some((2, 0)), false));
        // an Engine API answer alone also counts
        assert!(l.check(s(150), Some((2, 9)), false));
    }

    #[test]
    fn off_without_watchdog_usec() {
        assert_eq!(interval(None, None), None);
        assert_eq!(interval(Some("0"), None), None);
        assert_eq!(interval(Some("x"), None), None);
        assert_eq!(
            interval(Some("60000000"), None),
            Some(Duration::from_secs(60))
        );
        let me = std::process::id().to_string();
        assert!(interval(Some("1"), Some(&me)).is_some());
        assert_eq!(interval(Some("1"), Some("1")), None);
    }

    #[test]
    fn initial_sync_with_a_pinned_head_stays_alive() {
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        let mut l = Liveness::new(t0, Duration::from_secs(60));
        assert!(l.check(s(1000), Some((1, 0)), true));
        // sync ends: the clock starts then, not at boot
        assert!(l.check(s(1030), Some((1, 0)), false));
        assert!(!l.check(s(1091), Some((1, 0)), false));
    }

    #[test]
    fn a_write_held_lock_gives_no_signal_and_no_progress() {
        let h = std::sync::RwLock::new(1u64);
        let _w = h.write().unwrap();
        let sig = h.try_read().ok().map(|g| (*g, 0));
        let t0 = Instant::now();
        let mut l = Liveness::new(t0, Duration::from_secs(60));
        assert!(!l.check(t0 + Duration::from_secs(61), sig, false));
    }

    /// End to end: a fake NOTIFY_SOCKET receives pings while the chain lock is free and none
    /// once a thread parks on it (the engine thread stuck on the history lock).
    #[test]
    fn parked_engine_thread_stops_the_pings() {
        let dir = std::env::temp_dir().join(format!("wd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let hist = Arc::new(std::sync::RwLock::new(1u64));
        let h = hist.clone();
        run_thread(
            Duration::from_millis(40),
            Duration::from_millis(300),
            path.to_str().unwrap().into(),
            move || h.try_read().ok().map(|g| (*g, 0)),
            || false,
        );
        let mut buf = [0u8; 16];
        let n = rx.recv(&mut buf).expect("a ping while the lock is free");
        assert_eq!(&buf[..n], b"WATCHDOG=1");
        let _parked = hist.write().unwrap();
        // pings in flight, then the limit passes
        std::thread::sleep(Duration::from_millis(700));
        // bounded drain: a regression that keeps pinging fails instead of hanging
        let end = Instant::now() + Duration::from_secs(2);
        while rx.recv(&mut buf).is_ok() && Instant::now() < end {}
        assert!(rx.recv(&mut buf).is_err(), "pinged while parked");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn compaction_socket(_name: &str) -> (tempfile::TempDir, String, UnixDatagram) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify").to_str().unwrap().to_string();
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        (dir, path, rx)
    }

    fn receive(rx: &UnixDatagram) -> Option<String> {
        let mut buf = [0u8; 128];
        rx.recv(&mut buf)
            .ok()
            .map(|n| String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    fn assert_quiet(rx: &UnixDatagram) {
        rx.set_nonblocking(true).unwrap();
        assert_eq!(receive(rx), None);
    }

    #[test]
    fn stop_compaction_feeds_watchdog_until_it_ends() {
        let (dir, path, rx) = compaction_socket("compact");
        let guard = begin_compaction_stop(
            path,
            Some(Duration::from_millis(40)),
            Duration::from_secs(30),
        );
        assert_eq!(
            receive(&rx).as_deref(),
            Some("EXTEND_TIMEOUT_USEC=900000000")
        );
        for _ in 0..4 {
            assert_eq!(receive(&rx).as_deref(), Some("WATCHDOG=1"));
        }
        drop(guard);
        assert_quiet(&rx);
        drop(rx);
        drop(dir);
    }

    #[test]
    fn stop_compaction_stops_feeding_watchdog_at_the_extension_limit() {
        let (dir, path, rx) = compaction_socket("compact-limit");
        let mut guard = begin_compaction_stop(
            path,
            Some(Duration::from_millis(20)),
            Duration::from_millis(80),
        );
        assert_eq!(
            receive(&rx).as_deref(),
            Some("EXTEND_TIMEOUT_USEC=900000000")
        );
        assert_eq!(receive(&rx).as_deref(), Some("WATCHDOG=1"));
        let t = guard.thread.take().unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while !t.is_finished() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(t.is_finished(), "the feeder outlived the stop extension");
        t.join().unwrap();
        rx.set_nonblocking(true).unwrap();
        while receive(&rx).is_some() {}
        std::thread::sleep(Duration::from_millis(60));
        assert_quiet(&rx);
        drop(rx);
        drop(dir);
    }

    #[test]
    fn stop_compaction_without_watchdog_only_extends_the_timeout() {
        let (dir, path, rx) = compaction_socket("compact-off");
        let guard = begin_compaction_stop(path, None, Duration::from_secs(30));
        assert_eq!(
            receive(&rx).as_deref(),
            Some("EXTEND_TIMEOUT_USEC=900000000")
        );
        drop(guard);
        assert_quiet(&rx);
        drop(rx);
        drop(dir);
    }

    #[test]
    fn watchdog_reads_do_not_keep_the_observed_node_alive() {
        let node = Arc::new(7u64);
        let weak = Arc::downgrade(&node);
        assert_eq!(read_weak(&weak, |n| *n), Some(7));
        assert_eq!(Arc::strong_count(&node), 1);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let w = weak.clone();
        let reader = std::thread::spawn(move || {
            read_weak(&w, |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            })
        });
        entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        drop(node);

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            wait_for_read();
            done_tx.send(weak.upgrade().is_none()).unwrap();
        });
        assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_err());
        release_tx.send(()).unwrap();
        assert!(done_rx.recv_timeout(Duration::from_secs(3)).unwrap());
        reader.join().unwrap();
        waiter.join().unwrap();
        let gone = std::sync::Weak::<u64>::new();
        assert_eq!(read_weak(&gone, |n| *n), None);
    }

    /// The two early-cover tests share the handoff flag.
    static EARLY_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn early_socket() -> (tempfile::TempDir, String, UnixDatagram) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify").to_str().unwrap().to_string();
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        (dir, path, rx)
    }

    fn early_receive(rx: &UnixDatagram) -> Option<String> {
        let mut buf = [0u8; 64];
        rx.recv(&mut buf)
            .ok()
            .map(|n| String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    /// The early cover keeps pinging well past one watchdog interval, as a snap sync needs.
    #[test]
    fn early_cover_pings_until_the_follower_watchdog_starts() {
        let _serial = EARLY_TEST.lock().unwrap_or_else(|e| e.into_inner());
        FOLLOWER_WATCHDOG.store(false, Relaxed);
        let (_dir, path, rx) = early_socket();
        let mut guard = begin_early_cover(path, Duration::from_millis(40));
        for _ in 0..6 {
            assert_eq!(early_receive(&rx).as_deref(), Some("WATCHDOG=1"));
        }
        // The follower's watchdog starts: the cover stops without waiting for the guard.
        FOLLOWER_WATCHDOG.store(true, Relaxed);
        let t = guard.thread.take().unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while !t.is_finished() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            t.is_finished(),
            "the early cover kept running after the handoff"
        );
        t.join().unwrap();
        rx.set_nonblocking(true).unwrap();
        while early_receive(&rx).is_some() {}
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(early_receive(&rx), None, "pinged after the handoff");
        drop(guard);
        FOLLOWER_WATCHDOG.store(false, Relaxed);
    }

    /// Dropping the guard (snap sync or the build ended without a follower) ends the pings
    /// and the thread, so nothing of the cover outlives the start.
    #[test]
    fn dropping_the_early_cover_ends_its_pings_and_thread() {
        let _serial = EARLY_TEST.lock().unwrap_or_else(|e| e.into_inner());
        FOLLOWER_WATCHDOG.store(false, Relaxed);
        let (_dir, path, rx) = early_socket();
        let guard = begin_early_cover(path, Duration::from_millis(40));
        assert_eq!(early_receive(&rx).as_deref(), Some("WATCHDOG=1"));
        assert_eq!(early_receive(&rx).as_deref(), Some("WATCHDOG=1"));
        let started = Instant::now();
        drop(guard);
        // A tick is 20 ms; the drop wakes the thread instead of waiting for a long sleep.
        assert!(started.elapsed() < Duration::from_secs(2));
        rx.set_nonblocking(true).unwrap();
        while early_receive(&rx).is_some() {}
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(
            early_receive(&rx),
            None,
            "pinged after the guard was dropped"
        );
    }

    #[test]
    fn snap_work_is_recorded_only_when_snap_sync_says_it_began() {
        SNAP_WORK_BEGAN.store(false, Relaxed);
        assert!(!snap_work_began());
        note_snap_work_began();
        assert!(snap_work_began());
        SNAP_WORK_BEGAN.store(false, Relaxed);
    }

    #[test]
    fn a_cover_without_a_watchdog_is_not_running() {
        let cover = EarlyCover {
            done: None,
            thread: None,
        };
        assert!(!cover.is_running());
    }

    #[test]
    fn the_handoff_waits_for_the_follower_thread_to_start() {
        let _serial = EARLY_TEST.lock().unwrap_or_else(|e| e.into_inner());
        FOLLOWER_WATCHDOG.store(false, Relaxed);
        note_follower_watchdog(false);
        assert!(!FOLLOWER_WATCHDOG.load(Relaxed));
        note_follower_watchdog(true);
        assert!(FOLLOWER_WATCHDOG.load(Relaxed));
        FOLLOWER_WATCHDOG.store(false, Relaxed);
    }
}
