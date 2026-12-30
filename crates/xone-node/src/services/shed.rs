use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex, MutexGuard, PoisonError,
};
use std::time::{Duration, Instant};

const ON_ABOVE_MS: u64 = 100;
const OFF_BELOW_MS: u64 = 50;
const OFF_AFTER_MS: u64 = 1000;
const BUILD_PERCENT: u64 = 60;
const SAMPLE: Duration = Duration::from_millis(50);

#[derive(Default)]
struct Mark {
    due: Option<i64>,
    paused_at: Option<i64>,
}

pub struct Beat {
    origin: Instant,
    mark: Mutex<Mark>,
    lag_ms: AtomicU64,
    shed: Arc<AtomicBool>,
    solo: AtomicBool,
    #[cfg(test)]
    builds: AtomicU64,
}

impl Default for Beat {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            mark: Mutex::default(),
            lag_ms: AtomicU64::new(0),
            shed: Arc::default(),
            solo: AtomicBool::new(false),
            #[cfg(test)]
            builds: AtomicU64::new(0),
        }
    }
}

impl Beat {
    pub(crate) fn shed_flag(&self) -> Arc<AtomicBool> {
        self.shed.clone()
    }

    pub(crate) fn lag_ms(&self) -> u64 {
        self.lag_ms.load(Ordering::Relaxed)
    }

    pub(crate) fn set_solo(&self, solo: bool) {
        self.solo.store(solo, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn is_solo(&self) -> bool {
        self.solo.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn builds(&self) -> u64 {
        self.builds.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn lag_now(&self) -> Option<u64> {
        self.lag_at(self.now())
    }

    fn now(&self) -> i64 {
        i64::try_from(self.origin.elapsed().as_millis()).unwrap_or(i64::MAX)
    }

    #[cfg(test)]
    pub(crate) fn armed(&self) -> bool {
        self.mark().due.is_some()
    }

    fn mark(&self) -> MutexGuard<'_, Mark> {
        self.mark.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn due_at(&self, now: i64, allowance_ms: u64) {
        let allowance = i64::try_from(allowance_ms).unwrap_or(i64::MAX);
        *self.mark() = Mark {
            due: Some(now.saturating_add(allowance)),
            paused_at: None,
        };
    }

    fn pause_at(&self, now: i64) {
        self.mark().paused_at = Some(now);
    }

    fn resume_at(&self, now: i64) {
        let mut m = self.mark();
        if let Some(at) = m.paused_at.take() {
            m.due = m.due.map(|d| d.saturating_add(now.saturating_sub(at)));
        }
    }

    fn lag_at(&self, now: i64) -> Option<u64> {
        let m = self.mark();
        let due = m.due?;
        if m.paused_at.is_some() {
            return Some(0);
        }
        Some(u64::try_from(now.saturating_sub(due)).unwrap_or(0))
    }

    fn sample_at(&self, shedder: &mut Shedder, now: i64) {
        let lag = self.lag_at(now);
        let was = self.shed.load(Ordering::Relaxed);
        let on = shedder.step(lag, now) && !self.solo.load(Ordering::Relaxed);
        self.shed.store(on, Ordering::Relaxed);
        self.lag_ms.store(lag.unwrap_or(0), Ordering::Relaxed);
        if on && !was {
            tracing::warn!(
                lag_ms = lag,
                "the producer is late: heavy RPC calls are refused until it catches up"
            );
        } else if was && !on {
            tracing::info!("the producer caught up: heavy RPC calls are served again");
        }
    }

    pub(crate) fn pass_started(&self) {
        self.due_at(self.now(), 0);
    }

    pub(crate) fn pause(&self) {
        self.pause_at(self.now());
    }

    pub(crate) fn resume(&self) {
        self.resume_at(self.now());
    }

    pub(crate) fn disarm(&self) {
        *self.mark() = Mark::default();
    }

    pub(crate) fn building(self: &Arc<Self>, mine_period_s: u64) -> Building {
        let allowance = mine_period_s.max(1).saturating_mul(10 * BUILD_PERCENT);
        self.due_at(self.now(), allowance);
        #[cfg(test)]
        self.builds.fetch_add(1, Ordering::Relaxed);
        Building(self.clone())
    }

    pub(crate) fn disarm_on_drop(self: &Arc<Self>) -> Disarm {
        Disarm(self.clone())
    }

    pub(crate) fn watch(&self, stop: &AtomicBool) {
        let mut shedder = Shedder::default();
        while !stop.load(Ordering::Relaxed) {
            self.sample_at(&mut shedder, self.now());
            std::thread::sleep(SAMPLE);
        }
        self.shed.store(false, Ordering::Relaxed);
        self.lag_ms.store(0, Ordering::Relaxed);
    }
}

pub(crate) struct Building(Arc<Beat>);

impl Drop for Building {
    fn drop(&mut self) {
        self.0.pass_started();
    }
}

pub(crate) struct Disarm(Arc<Beat>);

impl Drop for Disarm {
    fn drop(&mut self) {
        self.0.disarm();
    }
}

#[derive(Default)]
struct Shedder {
    on: bool,
    calm_since: Option<i64>,
}

impl Shedder {
    fn step(&mut self, lag_ms: Option<u64>, now: i64) -> bool {
        let Some(lag) = lag_ms else {
            *self = Self::default();
            return false;
        };
        if lag > ON_ABOVE_MS {
            self.on = true;
            self.calm_since = None;
        } else if self.on && lag < OFF_BELOW_MS {
            let since = *self.calm_since.get_or_insert(now);
            if now.saturating_sub(since) >= i64::try_from(OFF_AFTER_MS).unwrap_or(i64::MAX) {
                *self = Self::default();
            }
        } else {
            self.calm_since = None;
        }
        self.on
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        beat: Arc<Beat>,
        shedder: Shedder,
        now: i64,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                beat: Arc::default(),
                shedder: Shedder::default(),
                now: 0,
            }
        }

        fn run(&mut self, ms: i64) -> bool {
            let end = self.now + ms;
            let mut any = false;
            while self.now < end {
                self.now += 50;
                self.beat.sample_at(&mut self.shedder, self.now);
                any |= self.shed();
            }
            any
        }

        fn shed(&self) -> bool {
            self.beat.shed.load(Ordering::Relaxed)
        }

        fn idle_pass(&mut self) -> bool {
            self.beat.due_at(self.now, 0);
            self.beat.pause_at(self.now);
            let shed = self.run(50);
            self.beat.resume_at(self.now);
            shed
        }

        fn build(&mut self, ms: i64) -> bool {
            self.beat.due_at(self.now, 1200);
            let shed = self.run(ms);
            self.beat.due_at(self.now, 0);
            shed
        }
    }

    #[test]
    fn an_idle_producer_never_sheds() {
        let mut f = Fake::new();
        for _ in 0..200 {
            assert!(!f.idle_pass());
        }
    }

    #[test]
    fn a_standby_node_never_sheds() {
        let mut f = Fake::new();
        assert!(!f.run(10_000));
    }

    #[test]
    fn a_stall_sheds_and_clears_after_a_second_of_calm() {
        let mut f = Fake::new();
        f.beat.due_at(f.now, 0);
        f.run(100);
        assert!(!f.shed(), "100 ms is within the limit");
        f.run(100);
        assert!(f.shed());
        for _ in 0..19 {
            f.idle_pass();
        }
        assert!(f.shed(), "not yet a second of calm");
        for _ in 0..3 {
            f.idle_pass();
        }
        assert!(!f.shed());
    }

    #[test]
    fn lag_between_the_two_limits_does_not_switch() {
        let mut s = Shedder::default();
        for t in 0..100 {
            assert!(!s.step(Some(if t % 2 == 0 { 60 } else { 100 }), t * 50));
        }
        assert!(s.step(Some(101), 5_000));
        for t in 0..100 {
            let lag = if t % 2 == 0 { 0 } else { 60 };
            assert!(s.step(Some(lag), 5_050 + t * 50), "at step {t}");
        }
    }

    #[test]
    fn a_build_within_its_allowance_does_not_shed_and_a_late_one_does() {
        let mut f = Fake::new();
        assert!(!f.build(1300));
        assert!(!f.idle_pass());
        assert!(f.build(1400));
    }

    #[test]
    fn a_deliberate_wait_is_not_lag_and_leaves_the_allowance() {
        let mut f = Fake::new();
        f.beat.due_at(f.now, 1200);
        f.run(600);
        f.beat.pause_at(f.now);
        assert!(!f.run(5_000));
        f.beat.resume_at(f.now);
        assert!(!f.run(700), "600 ms of the allowance was left");
        assert!(f.run(100));
    }

    #[test]
    fn the_build_mark_clears_on_an_error_and_on_a_panic() {
        fn build(beat: &Arc<Beat>) -> Result<(), ()> {
            let _building = beat.building(2);
            Err(())
        }
        let beat = Arc::new(Beat::default());
        assert_eq!(build(&beat), Err(()));
        assert!(beat.lag_at(beat.now() + 500) >= Some(500));
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _building = beat.building(2);
            std::panic::panic_any(());
        }));
        assert!(caught.is_err());
        assert!(beat.lag_at(beat.now() + 500) >= Some(500));
    }

    #[test]
    fn the_allowance_is_60_percent_of_the_mine_period() {
        let beat = Arc::new(Beat::default());
        for (period, allowance) in [(2, 1200), (10, 6000), (0, 600)] {
            let _building = beat.building(period);
            let now = beat.now();
            assert_eq!(beat.lag_at(now + allowance - 50), Some(0), "{period}");
            assert!(beat.lag_at(now + allowance + 50) >= Some(1), "{period}");
        }
    }

    #[test]
    fn a_solo_node_reports_the_lag_and_never_sheds() {
        let mut f = Fake::new();
        f.beat.set_solo(true);
        f.beat.due_at(f.now, 0);
        assert!(!f.run(5_000));
        assert_eq!(f.beat.lag_ms(), 5_000);
    }

    #[test]
    fn disarming_clears_shedding_at_once() {
        let mut f = Fake::new();
        f.beat.due_at(f.now, 0);
        f.run(500);
        assert!(f.shed());
        drop(f.beat.disarm_on_drop());
        f.run(50);
        assert!(!f.shed());
    }
}
