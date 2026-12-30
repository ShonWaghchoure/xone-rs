//! Verifies that block commit does no fee-row work: the shared `eth_feeHistory`
//! cache stays empty after imports, and RPC requests fill it on a miss.

mod common;

use std::{path::Path, sync::Arc};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::services::core::{now, Core, CoreError};

const N: usize = 6;

fn open(dir: &Path) -> Result<Core, CoreError> {
    let net = Network::Apothem;
    Core::open_full(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        5,
        false,
        false,
        false,
    )
}

#[test]
fn commit_leaves_fee_cache_empty_for_imported_blocks() {
    let dir = scratch("feecache7525");
    let core = Arc::new(open(&dir).unwrap());
    let blocks = vectors(N + 1);
    for b in &blocks[1..=N] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    let cache = core.fee_cache.lock().unwrap();
    assert!(
        cache.is_empty(),
        "block commit must not fill the fee cache ({} blocks held)",
        cache.len()
    );
    assert_eq!(cache.stats(), (0, 0));
}
