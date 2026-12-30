//! Speculative `engine_newPayload` pre-warmer: collect the accounts, slots and bytecode a
//! payload names and read them on a bounded background thread while header checks and
//! sender recovery run. Reads only. A full queue or a newer payload drops the job; import
//! never waits.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{sync_channel, SyncSender, TrySendError},
        Arc, Weak,
    },
    thread,
};

use alloy_primitives::{Bytes, B256};
use xone_primitives::Header;
use xone_rpc::api::EngineNewPayload;
use xone_sync::store::Store;

use super::core::Core;

/// Jobs held at once. A further payload is dropped.
const QUEUE: usize = 2;

struct Job {
    number: u64,
    parent: B256,
    header: Header,
    transactions: Vec<Bytes>,
    block_access_list: Option<Bytes>,
}

/// One background reader for the payloads of this node.
pub struct PayloadWarm {
    tx: SyncSender<Job>,
    latest: Arc<AtomicU64>,
    #[cfg_attr(not(test), allow(dead_code))]
    dropped: Arc<AtomicU64>,
    #[cfg_attr(not(test), allow(dead_code))]
    warmed: Arc<AtomicU64>,
    #[cfg(test)]
    hold: Arc<std::sync::atomic::AtomicBool>,
}

impl PayloadWarm {
    /// Starts the worker. The thread ends when `core` is dropped.
    pub fn start(core: Weak<Core>) -> Self {
        let (tx, rx) = sync_channel::<Job>(QUEUE);
        let latest = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let warmed = Arc::new(AtomicU64::new(0));
        #[cfg(test)]
        let hold = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let latest_w = latest.clone();
        let warmed_w = warmed.clone();
        #[cfg(test)]
        let hold_w = hold.clone();
        let _ = thread::Builder::new()
            .name("payload-warm".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    #[cfg(test)]
                    while hold_w.load(Ordering::Relaxed) {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    if job.number < latest_w.load(Ordering::Relaxed) {
                        continue;
                    }
                    let Some(core) = core.upgrade() else {
                        break;
                    };
                    if warm_job(&core, &job) {
                        warmed_w.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        Self {
            tx,
            latest,
            dropped,
            warmed,
            #[cfg(test)]
            hold,
        }
    }

    /// Enqueue without waiting. A full queue drops the job.
    pub fn offer(&self, p: &EngineNewPayload) {
        self.latest.store(p.header.number, Ordering::Relaxed);
        let job = Job {
            number: p.header.number,
            parent: p.header.parent_hash,
            header: p.header.clone(),
            transactions: p.transactions.clone(),
            block_access_list: p.block_access_list.clone(),
        };
        match self.tx.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Jobs dropped because the queue was full or the worker had stopped.
    #[cfg(test)]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Jobs that finished a read pass.
    #[cfg(test)]
    pub fn warmed(&self) -> u64 {
        self.warmed.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn hold(&self, on: bool) {
        self.hold.store(on, Ordering::Relaxed);
    }
}

fn warm_job(core: &Core, job: &Job) -> bool {
    let chain_id = core.spec.chain_id;
    let mut txs = Vec::new();
    for raw in &job.transactions {
        if let Ok(t) = xone_executor::tx::decode(raw, chain_id) {
            txs.push(t);
        }
    }
    let mut keys = match job.block_access_list.as_ref() {
        Some(raw) => xone_executor::verified_hint(&job.header, raw)
            .map(|h| h.reads)
            .unwrap_or_else(|_| xone_executor::pending_keys(&txs, xone_executor::PREFETCH_MAX)),
        None => xone_executor::pending_keys(&txs, xone_executor::PREFETCH_MAX),
    };
    keys.truncate(xone_executor::PREFETCH_MAX);
    core.chain
        .try_with_store(|s| {
            let Ok(view) = Store::state_at(s, job.parent) else {
                return false;
            };
            xone_executor::warm_keys(&*view, &keys);
            for &(addr, slot) in &keys {
                if slot.is_some() {
                    continue;
                }
                let Some(acc) = view.account(addr) else {
                    continue;
                };
                if acc.code_hash.is_zero() || acc.code_hash == alloy_primitives::KECCAK256_EMPTY {
                    continue;
                }
                let _ = Store::code(s, acc.code_hash);
            }
            true
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use std::sync::Arc;
    use xone_primitives::Header;

    fn payload(n: u64) -> EngineNewPayload {
        EngineNewPayload {
            header: Header {
                number: n,
                parent_hash: B256::repeat_byte(1),
                ..Header::default()
            },
            claimed_hash: B256::repeat_byte(2),
            transactions: vec![],
            withdrawals: None,
            versioned_hashes: None,
            execution_requests: None,
            block_access_list: None,
            inclusion_list: None,
        }
    }

    fn open_core() -> (tempfile::TempDir, Arc<Core>) {
        let dir = tempfile::tempdir().unwrap();
        let (genesis, table) = crate::dev::chain_with_v2(
            &[alloy_primitives::Address::repeat_byte(1)],
            2,
            crate::dev::CHAIN_ID,
            crate::dev::Upgrades::Devnet,
        )
        .unwrap();
        let spec = xone_chainspec::load_custom(&table).unwrap();
        let genesis = xone_chainspec::Genesis::from_json(&genesis).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &dir.path().join("xone"), 0).unwrap());
        (dir, core)
    }

    #[test]
    fn a_full_queue_drops_the_next_payload_and_does_not_block() {
        let (_dir, core) = open_core();
        let warm = PayloadWarm::start(Arc::downgrade(&core));
        warm.hold(true);
        warm.offer(&payload(1));
        warm.offer(&payload(2));
        // the worker is held, so the two slots fill; further offers return at once
        let start = std::time::Instant::now();
        warm.offer(&payload(3));
        warm.offer(&payload(4));
        assert!(start.elapsed() < std::time::Duration::from_millis(200));
        assert!(warm.dropped() >= 1, "a full queue drops");
        warm.hold(false);
    }

    #[test]
    fn speculative_warming_does_not_move_the_head() {
        let (_dir, core) = open_core();
        let before = core.head();
        let warm = PayloadWarm::start(Arc::downgrade(&core));
        let mut p = payload(1);
        p.header.parent_hash = before.1;
        warm.offer(&p);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while warm.warmed() == 0 && std::time::Instant::now() < deadline {
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(core.head(), before);
    }
}
