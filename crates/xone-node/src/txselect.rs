//! The process-wide transaction selector of the block producer (`NodeBuilder::with_tx_selector`)
//! and its time budget (`--producer.tx-select-max-ms`). With no selector installed the producer
//! fills blocks exactly as before.

use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Arc, Mutex,
};

use xone_builder::producer::select_hook::TxSelector;

/// Makes one selector per block.
pub type Factory = Arc<dyn Fn() -> Box<dyn TxSelector> + Send + Sync>;

static FACTORY: Mutex<Option<Factory>> = Mutex::new(None);
static MAX_MS: AtomicU64 = AtomicU64::new(50);
static TIMEOUTS: AtomicU64 = AtomicU64::new(0);

pub fn install(f: Factory, max_ms: u64) {
    MAX_MS.store(max_ms, Relaxed);
    if let Ok(mut g) = FACTORY.lock() {
        *g = Some(f);
    }
}

/// `--producer.tx-select-max-ms`, also when no selector is installed yet.
pub fn set_max_ms(ms: u64) {
    MAX_MS.store(ms, Relaxed);
}

pub fn max_ms() -> u64 {
    MAX_MS.load(Relaxed)
}

/// A selector for the next block, if one is installed.
pub fn make() -> Option<Box<dyn TxSelector>> {
    FACTORY.lock().ok()?.as_ref().map(|f| f())
}

pub fn count_timeout() {
    TIMEOUTS.fetch_add(1, Relaxed);
}

/// Blocks whose selector ran out of time, since process start.
pub fn timeouts() -> u64 {
    TIMEOUTS.load(Relaxed)
}
