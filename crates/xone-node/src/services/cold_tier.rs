//! `--cold.datadir`: the single writer of the cold volume ([`xone_db::cold`]). One thread copies
//! closed, finalized segment chunks, and with `--cold.evict-hot` swaps hot files for links to the
//! verified copies. Block import never waits for it, apart from the rename itself.

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use xone_db::cold::{ColdError, ColdVolume, COLD_COPY_ERRORS};
use xone_sync::store::Store;

use super::core::Core;
use crate::lifecycle::{Service, ServiceError};

const MAX_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct ColdOpts {
    pub dir: PathBuf,
    pub batch: u64,
    pub evict: bool,
    pub keep: u64,
    pub poll: Duration,
}

pub struct ColdTierService {
    core: Arc<Core>,
    /// `<datadir>/xone`.
    root: PathBuf,
    opts: ColdOpts,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

struct Worker {
    core: Arc<Core>,
    root: PathBuf,
    opts: ColdOpts,
    stop: Arc<AtomicBool>,
    volume: Option<ColdVolume>,
}

impl ColdTierService {
    pub fn new(core: Arc<Core>, root: PathBuf, opts: ColdOpts) -> Self {
        Self {
            core,
            root,
            opts,
            stop: Arc::default(),
            thread: None,
        }
    }
}

impl Worker {
    fn open(&self) -> Result<ColdVolume, ColdError> {
        ColdVolume::open(
            &self.root,
            &self.opts.dir,
            self.core.spec.chain_id,
            self.core.genesis,
        )
    }

    /// The XDPoS committed block or the consensus client's finalized one, whichever is higher.
    fn finalized(&self) -> u64 {
        let committed = self.core.chain.committed().map_or(0, |l| l.number);
        let tag = self.core.chain.with_store(|s| s.engine_tags().1);
        let engine = tag.and_then(|h| self.core.hist.read().number_of(h));
        committed.max(engine.unwrap_or(0))
    }

    /// One pass. True when more chunks wait.
    fn tick(&mut self) -> Result<bool, ColdError> {
        let finalized = self.finalized();
        let mut volume = match self.volume.take() {
            Some(v) if v.attached() => v,
            _ => self.open()?,
        };
        let r = self.pass(&mut volume, finalized);
        self.volume = Some(volume);
        Ok(r?)
    }

    fn pass(&self, volume: &mut ColdVolume, finalized: u64) -> std::io::Result<bool> {
        let more = volume.copy_pass(finalized, self.opts.batch, &self.stop)?;
        if self.opts.evict {
            let list = volume.evictable(self.opts.keep, &self.stop)?;
            if !list.is_empty() {
                // the store's write lock: no rewind, freeze or backfill rewrites a file meanwhile
                self.core
                    .chain
                    .with_store_mut(|_| list.iter().try_for_each(|e| e.apply().map(|_| ())))?;
            }
        }
        Ok(more)
    }

    fn run(mut self) {
        let mut wait = self.opts.poll;
        while !self.stop.load(Relaxed) {
            match self.tick() {
                Ok(more) => wait = if more { Duration::ZERO } else { self.opts.poll },
                Err(_) if self.stop.load(Relaxed) => break,
                Err(e) => {
                    COLD_COPY_ERRORS.fetch_add(1, Relaxed);
                    wait = (wait * 2).clamp(self.opts.poll, MAX_BACKOFF);
                    tracing::warn!(
                        "cold tier: {e}; the node runs on the hot volume, next try in {wait:?}"
                    );
                }
            }
            let until = Instant::now() + wait;
            while !self.stop.load(Relaxed) && Instant::now() < until {
                std::thread::park_timeout(until.saturating_duration_since(Instant::now()));
            }
        }
    }
}

impl Service for ColdTierService {
    fn name(&self) -> &str {
        "cold-tier"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let mut w = Worker {
            core: self.core.clone(),
            root: self.root.clone(),
            opts: self.opts.clone(),
            stop: self.stop.clone(),
            volume: None,
        };
        match w.open() {
            Ok(v) => w.volume = Some(v),
            // the wrong volume stops the start; an absent one does not
            Err(e @ ColdError::Mismatch(_)) => return Err(ServiceError(e.to_string())),
            Err(e) => tracing::warn!("cold tier: {e}; retrying"),
        }
        let t = std::thread::Builder::new()
            .name("xone-cold-tier".into())
            .spawn(move || w.run())
            .map_err(|e| ServiceError(e.to_string()))?;
        self.thread = Some(t);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Relaxed);
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}
