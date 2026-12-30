//! Multi-block persistence buffer (`--engine.persistence-threshold`).
//!
//! With group commit (a node that does not sign) every block, tip blocks too, commits into the
//! environment's batch overlay ([`xone_db::mdbx::Env::begin_batch`]): the head, the state, the
//! indexes and the side blocks are read from memory over the tables, and MDBX is not written.
//! When more than `threshold` blocks are buffered, a persistence thread writes the older ones to
//! MDBX in one transaction. The newest `target` blocks (at least the head) stay in memory, so a
//! reorg among them writes nothing to MDBX. Once a group commit period has passed since the
//! last steady point, that thread also syncs MDBX. Every persist syncs the segment frames first.
//!
//! Crash contract: a buffered block is not in MDBX. A kill reopens at the last written block and
//! a power loss at the last synced one; the segment frames above it are cut (ADR-005 section 7)
//! and the blocks are executed again. Segment frames are synced before MDBX is, and no other
//! commit reaches MDBX while the buffer is open.

use std::{
    collections::VecDeque,
    thread::JoinHandle,
    time::{Duration, Instant},
};

use xone_db::{
    segments::{chunk_path, SegDir, SegFile},
    Cause, Segment,
};

use super::{Dead, MdbxStore, BATCH_BYTES};
use crate::store::{KillPoint, StoreError};

/// Blocks the asynchronous persistence may leave unwritten before an import waits for the
/// persistence thread.
const ASYNC_MAX_BLOCKS: u64 = 64;

/// Block counts of the persistence buffer ([`MdbxStore::set_buffer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferLimits {
    /// Blocks buffered before the persistence thread is started.
    pub threshold: u64,
    /// Newest blocks a persist leaves in memory; 0 is taken as 1. Kept below
    /// [`Self::max_blocks`] ([`MdbxStore::set_buffer`]).
    pub target: u64,
    /// Blocks buffered before an import waits for the persistence thread; at least 2.
    pub max_blocks: u64,
}

/// Why the persistence thread could not write: the message, and whether the disk or the map is
/// full (no failed sync, so no same-boot marker).
struct Failed {
    message: String,
    full: bool,
}

fn sync_error(e: impl std::fmt::Display) -> Failed {
    Failed {
        message: e.to_string(),
        full: false,
    }
}

/// Blocks the persistence buffer may hold before an import waits
/// (`--engine.max-buffered-blocks`), as last set; 0 while the buffer is off
/// (`xone_persist_buffer_max_blocks`).
pub static BUFFER_MAX_BLOCKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Microseconds imports spent waiting for the persistence thread at the buffer bound
/// (`xone_persist_buffer_stall_microseconds_total`).
pub static BUFFER_STALL_MICROS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Times an import reached the buffer bound and waited for the persistence thread (tests).
#[cfg(test)]
pub static BUFFER_STALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Gauges of the persistence buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BufferStats {
    /// Canonical blocks above the last one written to MDBX.
    pub depth: u64,
    /// Persists in flight (0 or 1).
    pub queued: u64,
    /// Persists completed.
    pub persisted: u64,
    /// Time the last persist took on its thread.
    pub last_persist: Duration,
}

struct Job {
    upto: u64,
    /// The thread ends on a steady point.
    sync: bool,
    /// `None` once joined.
    thread: Option<JoinHandle<Result<Duration, Failed>>>,
}

impl Drop for Job {
    /// The datadir is not closed under the thread.
    fn drop(&mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[derive(Default)]
pub(super) struct Buffer {
    pub(super) limits: Option<BufferLimits>,
    /// Highest block whose rows are in MDBX or on their way there. Meaningful while the batch
    /// is open.
    pub(super) flushed: u64,
    /// `(block, batch sequence)`: at that sequence the batch held every row up to that block.
    pub(super) marks: VecDeque<(u64, u64)>,
    job: Option<Job>,
    persisted: u64,
    last_persist: Duration,
    /// Test only: the next persist fails on its thread, as a failed flush or sync would.
    #[cfg(test)]
    pub(super) fail_next: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Milliseconds a persist thread of this store sleeps before it writes, so a test can hold it.
    #[cfg(test)]
    pub(super) delay_ms: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<D: SegDir> MdbxStore<D> {
    /// Turns asynchronous persistence on or off (`--db.async-persist`, off by default). On, every
    /// block commit, tip blocks too, publishes its rows into the batch overlay in memory, and the
    /// persistence buffer writes the older ones to MDBX on its thread; the newest block stays in
    /// memory until a later block, a steady point or the close writes it. Readers see a published
    /// block through the overlay at once. A crash loses the blocks not yet written: the restart
    /// opens at the last persisted block. Off, the buffer is turned off too unless the caller set
    /// it. A node that signs keeps it off unless its operator accepts that crash contract.
    pub fn set_async_persist(&mut self, on: bool) {
        self.async_persist = on;
        if on {
            self.set_buffer(Some(BufferLimits {
                threshold: 1,
                target: 1,
                max_blocks: ASYNC_MAX_BLOCKS,
            }));
        } else {
            self.set_buffer(None);
        }
    }

    /// Whether asynchronous persistence is on.
    pub fn async_persist(&self) -> bool {
        self.async_persist
    }

    /// Turns the persistence buffer on. It has no effect on a store without group commit (a node
    /// that signs writes and syncs every block). `None` (the default) or a zero threshold: off.
    pub fn set_buffer(&mut self, limits: Option<BufferLimits>) {
        use std::sync::atomic::Ordering::Relaxed;
        self.buffer.limits = limits
            .filter(|l| l.threshold > 0 && (self.cfg.group_commit.is_some() || self.async_persist))
            .map(|mut l| {
                // the cap only holds while a persist can leave fewer blocks than it: with
                // target >= max_blocks (or max_blocks < 2) the goal is at or below the last
                // written block, no persist starts, and the buffer grows past max_blocks
                let given = l;
                l.max_blocks = l.max_blocks.max(2);
                l.target = l.target.min(l.max_blocks - 1);
                if l != given {
                    tracing::warn!(
                        "--engine.max-buffered-blocks {} and --engine.memory-block-buffer-target {}: the persistence buffer uses {} and {}",
                        given.max_blocks,
                        given.target,
                        l.max_blocks,
                        l.target
                    );
                }
                l
            });
        BUFFER_MAX_BLOCKS.store(self.buffer.limits.map_or(0, |l| l.max_blocks), Relaxed);
    }

    /// Test only: a persist is in flight and its thread has finished.
    #[cfg(test)]
    pub(super) fn persist_finished(&self) -> bool {
        self.buffer
            .job
            .as_ref()
            .is_some_and(|j| j.thread.as_ref().is_some_and(JoinHandle::is_finished))
    }

    /// Collects a persist that has finished, so its failure stops the store before the next
    /// write. A persist still running is left alone.
    pub(super) fn collect_persist(&mut self) -> Result<(), StoreError> {
        let done = |j: &Job| j.thread.as_ref().is_some_and(JoinHandle::is_finished);
        if self.buffer.job.as_ref().is_some_and(done) {
            self.join_persist()?;
        }
        Ok(())
    }

    /// The id of the last transaction MDBX committed: buffered writes do not move it.
    pub fn mdbx_txn_id(&self) -> Result<u64, StoreError> {
        self.env
            .last_txn_id()
            .map_err(|e| StoreError::Read(e.to_string()))
    }

    /// Under the persistence buffer, the newest block a crash of the process would keep; `None`
    /// with the buffer off (a crash then keeps every block, or all but a catch-up batch).
    pub fn buffer_persisted(&self) -> Option<u64> {
        self.buffer.limits?;
        self.deferred.map(|first| first.saturating_sub(1))
    }

    pub fn buffer_stats(&self) -> BufferStats {
        BufferStats {
            depth: match self.env.batch_open() {
                true => self.head.0.saturating_sub(self.buffer.flushed),
                false => 0,
            },
            queued: u64::from(self.buffer.job.is_some()),
            persisted: self.buffer.persisted,
            last_persist: self.buffer.last_persist,
        }
    }

    /// Before a buffered block's rows: collects a finished persist, opens the batch and marks
    /// where the rows of the blocks up to the head end.
    pub(super) fn buffer_block(&mut self) -> Result<(), StoreError> {
        self.collect_persist()?;
        if !self.env.batch_open() {
            self.env.begin_batch();
            self.buffer.flushed = self.head.0;
            self.buffer.marks.clear();
        }
        self.buffer
            .marks
            .push_back((self.head.0, self.env.batch_seq()));
        Ok(())
    }

    /// Waits for the persist in flight. Its failure stops the store.
    pub(super) fn join_persist(&mut self) -> Result<(), StoreError> {
        let Some(mut job) = self.buffer.job.take() else {
            return Ok(());
        };
        let Some(thread) = job.thread.take() else {
            return Ok(());
        };
        match thread.join() {
            Ok(Ok(took)) => {
                self.buffer.persisted += 1;
                self.buffer.last_persist = took;
                if job.sync {
                    self.deferred = (self.head.0 > job.upto).then_some(job.upto + 1);
                    self.steady_at = Instant::now();
                }
                self.step(KillPoint::KB2)
            }
            Ok(Err(e)) => {
                tracing::error!(
                    "xone-db: the persistence buffer was not written: {}; a restart reopens at the last persisted block (fail-stop)",
                    e.message
                );
                if e.full {
                    self.dead = Some(Dead::Failed(Cause::NoSpace));
                    return Err(StoreError::Degraded(Cause::NoSpace));
                }
                Err(self.sync_failed())
            }
            Err(_) => Err(self.fail_stop(Cause::Io)),
        }
    }

    /// After a buffered block is published: starts a persist when one is due, and waits when the
    /// buffer is at its bound (backpressure).
    pub(super) fn persist_due(&mut self) -> Result<(), StoreError> {
        let Some(l) = self.buffer.limits else {
            return Ok(());
        };
        let head = self.head.0;
        let full = self.env.batch_bytes() >= BATCH_BYTES;
        let over = |flushed: u64| full || head.saturating_sub(flushed) > l.max_blocks;
        if over(self.buffer.flushed) {
            let waited = Instant::now();
            let joined = self.join_persist();
            #[cfg(test)]
            BUFFER_STALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            BUFFER_STALL_MICROS.fetch_add(
                u64::try_from(waited.elapsed().as_micros()).unwrap_or(u64::MAX),
                std::sync::atomic::Ordering::Relaxed,
            );
            joined?;
        }
        if self.buffer.job.is_some()
            || (!over(self.buffer.flushed)
                && head.saturating_sub(self.buffer.flushed) <= l.threshold.max(l.target))
        {
            return Ok(());
        }
        let goal = head.saturating_sub(l.target.max(1));
        let mark = self
            .buffer
            .marks
            .iter()
            .rev()
            .find(|(n, _)| *n <= goal && *n > self.buffer.flushed)
            .copied();
        match mark {
            Some((n, seq)) => self.spawn_persist(n, seq),
            // the bytes of one block are over the bound: written on this thread
            None if full => self.steady(),
            None => Ok(()),
        }
    }

    fn spawn_persist(&mut self, upto: u64, seq: u64) -> Result<(), StoreError> {
        self.step(KillPoint::KB1)?;
        let sync = self
            .cfg
            .group_commit
            .is_some_and(|period| self.steady_at.elapsed() >= period);
        let from = self.deferred.unwrap_or(upto);
        let mut files = Vec::new();
        let mut new_chunk = false;
        // Every persist writes MDBX (WriteMap + SafeNoSync), and the kernel can write those pages
        // back before the next steady point. The segment frames they reference are synced first,
        // also when this persist is not a steady point (sync == false).
        for s in Segment::ALL {
            let last = self.segs.chunk(s, upto.max(from));
            let mut c = self.segs.chunk(s, from);
            new_chunk |= self.segs.chunk(s, from.saturating_sub(1)) != last;
            while c <= last {
                match self.segs.dir.open(&chunk_path(s, c)) {
                    Ok(f) => files.extend(f),
                    Err(e) => return Err(self.io_failed(&e)),
                }
                let next = self.segs.next_chunk(s, c);
                if next <= c {
                    break;
                }
                c = next;
            }
        }
        // a chunk file made since the last persist: its name, once in a chunk's span of blocks
        if new_chunk {
            self.segs.sync_dirs().map_err(|_| self.sync_failed())?;
        }
        let env = self.env.clone();
        #[cfg(test)]
        let fail_next = self.buffer.fail_next.clone();
        #[cfg(test)]
        let delay_ms = self.buffer.delay_ms.clone();
        let thread = std::thread::Builder::new()
            .name("xone-persist".into())
            .spawn(move || {
                let t = Instant::now();
                #[cfg(test)]
                std::thread::sleep(std::time::Duration::from_millis(
                    delay_ms.load(std::sync::atomic::Ordering::Relaxed),
                ));
                #[cfg(test)]
                if fail_next.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return Err(Failed {
                        message: "injected persist failure".into(),
                        full: false,
                    });
                }
                for f in &mut files {
                    f.sync_all().map_err(sync_error)?;
                }
                env.flush_batch_through(seq).map_err(|e| Failed {
                    message: e.to_string(),
                    full: e.cause() == Cause::NoSpace,
                })?;
                if sync {
                    env.sync().map_err(sync_error)?;
                }
                Ok(t.elapsed())
            });
        let thread = match thread {
            Ok(t) => t,
            Err(e) => return Err(self.io_failed(&e)),
        };
        self.buffer.job = Some(Job {
            upto,
            sync,
            thread: Some(thread),
        });
        self.buffer.flushed = upto;
        self.buffer.marks.retain(|(n, _)| *n > upto);
        Ok(())
    }
}
