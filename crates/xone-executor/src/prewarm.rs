//! Speculative pre-warming beside the serial loop (`--engine.prewarm-workers`), and reuse of its
//! results (`--engine.prewarm-reuse`).
//!
//! While [`super::run_block`]'s serial loop runs transaction `i`, worker threads run later
//! transactions against the parent state. Their reads fill the caches the parent view and the code
//! store already share with the loop. Nothing a worker computes reaches the block unless reuse is
//! on and [`Warm::reuse`] finds every value it read unchanged in the block's state at its turn;
//! the loop then commits its diff in place of running the transaction. Off by default in the
//! library; the node turns the workers on.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use alloy_primitives::{Address, Bytes, B256, U256};
use xone_chainspec::ChainSpec;
use xone_evm::{
    route::{route, Route},
    spec::{XdcBlock, XdcRules},
};
use xone_state::{Account, StateRead};

use crate::engine2::Ran;
use crate::overlay::Overlay;
use crate::parallel::{credit_fee, speculate, Shared, SpecTx};
use crate::{tx, DecodeRules, Env, Tx};

static WORKERS: AtomicUsize = AtomicUsize::new(0);
static REUSE: AtomicBool = AtomicBool::new(false);

static SPECULATED: AtomicU64 = AtomicU64::new(0);
static REUSED: AtomicU64 = AtomicU64::new(0);
static CONFLICTS: AtomicU64 = AtomicU64::new(0);

/// Worker threads that run a block's later transactions ahead of the serial loop. 0 (the library
/// default) starts none.
pub fn set_workers(n: usize) {
    WORKERS.store(n, Ordering::Relaxed);
}

/// Whether the serial loop commits a worker's result whose reads are still current. Off by default.
pub fn set_reuse(on: bool) {
    REUSE.store(on, Ordering::Relaxed);
}

/// The workers and reuse of the next block.
fn settings() -> (usize, bool) {
    #[cfg(test)]
    if let Some(x) = tests::SETTINGS.with(std::cell::Cell::get) {
        return x;
    }
    (
        WORKERS.load(Ordering::Relaxed),
        REUSE.load(Ordering::Relaxed),
    )
}

/// Process-wide counts since start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Transactions a worker ran to the end.
    pub speculated: u64,
    /// Results the serial loop committed without running the transaction again.
    pub reused: u64,
    /// Results that were ready but not usable (a value read had changed, or a case reuse refuses).
    pub conflicts: u64,
}

/// See [`Stats`].
pub fn stats() -> Stats {
    Stats {
        speculated: SPECULATED.load(Ordering::Relaxed),
        reused: REUSED.load(Ordering::Relaxed),
        conflicts: CONFLICTS.load(Ordering::Relaxed),
    }
}

/// Everything a worker reads; all of it is immutable for the life of the block.
#[derive(Clone, Copy)]
pub(crate) struct Block<'a> {
    pub view: Shared<'a>,
    pub spec: &'a ChainSpec,
    pub rules: &'a XdcRules,
    pub block: &'a XdcBlock,
    pub owner: Option<Address>,
    pub eip158: bool,
    pub raws: &'a [Bytes],
    pub senders: Option<&'a [Address]>,
    pub decode: DecodeRules,
}

/// The state one block's workers share with the serial loop.
pub(crate) struct State {
    cancel: AtomicBool,
    /// The next transaction a worker takes. Transaction 0 runs at once on the serial loop.
    next: AtomicUsize,
    /// The transaction the serial loop is at; a worker skips what is not ahead of it.
    at: AtomicUsize,
    /// One slot per transaction, filled only when reuse is on.
    done: Vec<Mutex<Option<(Tx, SpecTx)>>>,
    reuse: bool,
    workers: usize,
}

impl State {
    /// `None` when no worker is wanted.
    pub(crate) fn new(txs: usize, reuse_allowed: bool) -> Option<Self> {
        let (workers, reuse) = settings();
        let workers = workers.min(txs.saturating_sub(1));
        (workers > 0).then(|| Self {
            cancel: AtomicBool::new(false),
            next: AtomicUsize::new(1),
            at: AtomicUsize::new(0),
            done: (0..txs).map(|_| Mutex::new(None)).collect(),
            reuse: reuse_allowed && reuse,
            workers,
        })
    }

    /// Spawns the workers on `scope`. Dropping the handle cancels them; the scope then joins,
    /// which waits for at most the transaction each one is in.
    pub(crate) fn start<'scope, 'env>(
        &'env self,
        scope: &'scope std::thread::Scope<'scope, 'env>,
        block: Block<'env>,
    ) -> Warm<'env> {
        for _ in 0..self.workers {
            // a thread that cannot be spawned leaves the block with fewer workers
            let spawned = std::thread::Builder::new()
                .name("exec-prewarm".into())
                .spawn_scoped(scope, move || self.work(block));
            // a test that wants every result ready before the loop starts
            #[cfg(test)]
            if tests::LOCKSTEP.with(std::cell::Cell::get) {
                if let Ok(h) = spawned {
                    let _ = h.join();
                }
                continue;
            }
            drop(spawned);
        }
        Warm(self)
    }

    fn work(&self, b: Block<'_>) {
        // ponytail: cancellation is between transactions; one in flight runs to its gas limit.
        // An interrupting inspector would cut it short.
        while !self.cancel.load(Ordering::Relaxed) {
            let index = self.next.fetch_add(1, Ordering::Relaxed);
            if index >= b.raws.len() {
                return;
            }
            if index <= self.at.load(Ordering::Relaxed) {
                continue;
            }
            // a speculation runs on stale state: whatever goes wrong in it is not the block's
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.one(&b, index);
            }));
        }
    }

    fn one(&self, b: &Block<'_>, index: usize) -> Option<()> {
        let t = decode(b, index)?;
        if !matches!(route(b.rules, t.to), Route::Evm) || t.frame.is_some() {
            return None;
        }
        // a later transaction of one sender fails the nonce check on the parent state, so it is
        // shown its own nonce. Such a result only warms: it is never kept for reuse.
        let nonce = b.view.account(t.from).map_or(0, |a| a.nonce);
        let view = Nonced {
            base: b.view,
            who: t.from,
            nonce: (nonce != t.nonce).then_some(t.nonce),
        };
        let out = speculate(
            b.spec,
            &view,
            &b.view,
            b.view.wide.to_vec(),
            b.rules,
            b.block,
            b.owner,
            b.eip158,
            &t,
            index,
        )
        .ok()?;
        SPECULATED.fetch_add(1, Ordering::Relaxed);
        if self.reuse && view.nonce.is_none() {
            *self
                .done
                .get(index)?
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some((t, out));
        }
        Some(())
    }
}

fn decode(b: &Block<'_>, index: usize) -> Option<Tx> {
    let known = match b.senders {
        Some(s) => Some(*s.get(index)?),
        None => None,
    };
    let mut t = tx::decode_rules(
        b.raws.get(index)?,
        b.spec.chain_id,
        known,
        b.decode.homestead,
        b.decode.profile,
        b.decode.pq_tx,
    )
    .ok()?;
    if known.is_none() {
        t.recover_authorities();
    }
    Some(t)
}

/// The serial loop's handle on the workers of its block.
pub(crate) struct Warm<'a>(&'a State);

impl Drop for Warm<'_> {
    fn drop(&mut self) {
        self.0.cancel.store(true, Ordering::Relaxed);
    }
}

impl Warm<'_> {
    /// The serial loop is at transaction `index`.
    pub(crate) fn at(&self, index: usize) {
        self.0.at.store(index, Ordering::Relaxed);
    }

    /// The worker's result for `t` at `index`, committed to `db`, when running `t` on `db` now
    /// would give the same: every account and slot the worker read holds the value it read.
    /// `None` leaves `db` untouched and the caller runs the transaction.
    ///
    /// The caller has made the block-level and per-transaction checks and calls this only where
    /// the transaction would run in the EVM with no token fee, tracer or Amsterdam accounting.
    pub(crate) fn reuse<V: StateRead, E: Env>(
        &self,
        index: usize,
        t: &Tx,
        db: &mut Overlay<'_, V, E>,
        parent: &V,
        eip158: bool,
    ) -> Option<Ran> {
        let (ran_tx, spec) = self
            .0
            .done
            .get(index)?
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        let out = (ran_tx == *t)
            .then(|| commit(spec, db, parent, eip158))
            .flatten();
        match out {
            Some(_) => REUSED.fetch_add(1, Ordering::Relaxed),
            None => CONFLICTS.fetch_add(1, Ordering::Relaxed),
        };
        out
    }
}

fn wide(a: &Option<Account>) -> bool {
    a.as_ref().is_some_and(|a| a.balance.is_wide())
}

fn commit<V: StateRead, E: Env>(
    mut s: SpecTx,
    db: &mut Overlay<'_, V, E>,
    parent: &V,
    eip158: bool,
) -> Option<Ran> {
    // Cases left to the serial loop: a pending unfinalised slot (the commit would have to
    // finalise it); a wiped or deleted account (its storage goes with it); a write the value
    // check below does not cover; a wide balance (the EVM's side map would have to follow).
    if db.has_unfinalised()
        || !s.wiped.is_empty()
        || s.diff
            .accounts
            .iter()
            .any(|(a, x)| x.is_none() || wide(x) || !s.reads_accounts.contains_key(a))
        || s.diff
            .storage
            .keys()
            .any(|k| !s.reads_slots.contains_key(k))
    {
        return None;
    }
    if s.reads_accounts
        .iter()
        .any(|(a, read)| wide(read) || db.account(*a) != *read)
        || s.reads_slots
            .iter()
            .any(|((a, k), read)| db.slot(*a, *k) != *read)
    {
        return None;
    }
    if let Some((who, _)) = s.fee {
        let now = db.account(who);
        if wide(&now) {
            return None;
        }
        if !credit_fee(&mut s, &BTreeMap::from([(who, now)]), parent, eip158) {
            return None;
        }
        if s.diff.accounts.get(&who).is_some_and(wide) {
            return None;
        }
    }
    db.apply_committed(s.diff, s.codes);
    Some(Ran {
        gas: s.gas,
        execution_gas: s.gas,
        state_gas: 0,
        total_gas_spent: s.max_used,
        success: s.success,
        logs: s.logs,
        output: s.output,
        halt: s.halt,
        prestate: None,
        fee: None,
    })
}

/// The parent state with the nonce of one sender replaced.
struct Nonced<'a> {
    base: Shared<'a>,
    who: Address,
    nonce: Option<u64>,
}

impl StateRead for Nonced<'_> {
    fn account(&self, a: Address) -> Option<Account> {
        let read = self.base.account(a);
        match self.nonce {
            Some(nonce) if a == self.who => {
                #[expect(
                    clippy::manual_unwrap_or_default,
                    reason = "an absent account reads as an empty one, as in `credit_fee`"
                )]
                let mut x = match read {
                    Some(x) => x,
                    None => Account::default(),
                };
                x.nonce = nonce;
                Some(x)
            }
            _ => read,
        }
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.base.storage(a, k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parallel::tests::Mem;
    use crate::{BlockOutcome, ExecError};
    use std::cell::Cell;
    use xone_primitives::{Header, WideBalance};

    thread_local! {
        pub(super) static SETTINGS: Cell<Option<(usize, bool)>> = const { Cell::new(None) };
        pub(super) static LOCKSTEP: Cell<bool> = const { Cell::new(false) };
    }

    /// The counts are process-wide: the tests that read them run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    /// Serial, cache-only, reuse with every result ready, reuse racing the loop.
    const MODES: [(usize, bool, bool); 4] = [
        (0, false, false),
        (3, false, false),
        (1, true, true),
        (3, true, false),
    ];

    const COUNTER: &[u8] = &[0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00];
    /// Stores the coinbase balance, which every transaction's fee changes.
    const COINBASE: &[u8] = &[0x41, 0x31, 0x60, 0x00, 0x55, 0x00];
    /// `SSTORE(CALLER, CALLVALUE)`, `LOG0`, returns 32 bytes.
    const STORE: &[u8] = &[
        0x34, 0x33, 0x55, 0x60, 0x20, 0x60, 0x00, 0xa0, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];
    const REVERT: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0xfd];
    const HALT: &[u8] = &[0xfe];
    /// `SELFDESTRUCT` to the caller.
    const BOOM: &[u8] = &[0x33, 0xff];
    const CODES: [&[u8]; 6] = [COUNTER, COINBASE, STORE, REVERT, HALT, BOOM];

    fn contract(i: usize) -> Address {
        Address::with_last_byte(0xa0 + u8::try_from(i).expect("few"))
    }

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (self.0 >> 33) % n
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Chain {
        Ethereum,
        Xdc,
    }

    struct World {
        spec: ChainSpec,
        mem: Mem,
        parent: Header,
        header: Header,
        txs: Vec<Tx>,
    }

    /// A block of `n` random transactions: several of one sender, shared and fresh recipients,
    /// contracts that conflict, revert, halt, log, self-destruct and create, and on XDC sign and
    /// randomize transactions too.
    fn world(chain: Chain, seed: u64, n: usize) -> World {
        let mut rng = Rng(seed);
        let (spec, number, price) = match chain {
            Chain::Ethereum => (
                xone_chainspec::EthereumNetwork::Mainnet
                    .spec()
                    .expect("mainnet"),
                12_500_000,
                1_000_000_000u64,
            ),
            // below the V2 switch: a V2 block needs a header with round data
            Chain::Xdc => (xone_chainspec::apothem(), 40_000_000, 50_000_000_000),
        };
        let mut mem = Mem {
            sync: true,
            ..Mem::default()
        };
        for (i, c) in CODES.iter().enumerate() {
            let code = Bytes::from_static(c);
            let h = alloy_primitives::keccak256(&code);
            mem.codes.insert(h, code);
            mem.accounts.insert(
                contract(i),
                Account {
                    nonce: 1,
                    code_hash: h,
                    balance: WideBalance::from(U256::from(5u64)),
                    ..Account::default()
                },
            );
        }
        let mut nonces = [0u64; 24];
        let mut txs = Vec::new();
        for k in 0..n {
            // mostly a sender of its own (reusable), sometimes one of the first four (a chain)
            let s = match rng.below(4) {
                0 => usize::try_from(rng.below(4)).expect("small"),
                _ => 4 + k % 20,
            };
            let from = Address::repeat_byte(0x30 + u8::try_from(s).expect("small"));
            mem.accounts.insert(
                from,
                Account {
                    balance: WideBalance::from(U256::from(10u128.pow(21))),
                    ..Account::default()
                },
            );
            let pick = rng.below(if chain == Chain::Xdc { 12 } else { 10 });
            let (to, value, data) = match pick {
                0..=5 => (
                    Some(contract(usize::try_from(pick).expect("small"))),
                    rng.below(3),
                    Bytes::new(),
                ),
                // a new recipient, and one every such transaction shares
                6 => (
                    Some(Address::with_last_byte(
                        0xc0 + u8::try_from(k % 60).expect("small"),
                    )),
                    1 + rng.below(100),
                    Bytes::new(),
                ),
                7 => (Some(contract(9)), 1 + rng.below(100), Bytes::new()),
                // creation of an empty contract, and of one with a byte of code
                8 => (None, 0, Bytes::from_static(&[0x00])),
                9 => (None, 0, Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0xf3])),
                10 => (
                    Some(xone_evm::route::BLOCK_SIGNERS),
                    0,
                    Bytes::from_static(&[1; 4]),
                ),
                _ => (
                    Some(xone_evm::route::RANDOMIZE),
                    0,
                    Bytes::from_static(&[2; 4]),
                ),
            };
            txs.push(Tx {
                ty: 0,
                chain_id: Some(spec.chain_id),
                nonce: nonces[s],
                gas_price: U256::from(price),
                priority_fee: None,
                gas: 200_000,
                to,
                value: U256::from(value),
                data,
                access_list: vec![],
                from,
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            });
            nonces[s] += 1;
        }
        let parent = Header {
            number: number - 1,
            gas_limit: 420_000_000,
            timestamp: 1_620_000_000,
            difficulty: U256::from(1u64 << 40),
            ..Header::default()
        };
        let header = Header {
            number,
            gas_limit: 420_000_000,
            timestamp: 1_620_000_013,
            difficulty: U256::from(1u64 << 40),
            coinbase: Address::repeat_byte(0xcb),
            parent_hash: parent.hash(),
            ..Header::default()
        };
        World {
            spec,
            mem,
            parent,
            header,
            txs,
        }
    }

    fn run(
        w: &World,
        (workers, reuse, lockstep): (usize, bool, bool),
    ) -> Result<BlockOutcome, ExecError> {
        SETTINGS.with(|c| c.set(Some((workers, reuse))));
        LOCKSTEP.with(|c| c.set(lockstep));
        let body = crate::Body {
            transactions: w.txs.iter().map(Tx::unsigned_raw).collect(),
            uncles: vec![],
            withdrawals: None,
            epoch_proof: None,
        };
        let senders: Vec<Address> = w.txs.iter().map(|t| t.from).collect();
        let out = crate::execute_simulated(
            &w.spec,
            &w.mem,
            &w.header,
            w.header.coinbase,
            &body,
            &senders,
            &w.parent,
            &w.mem,
            crate::SimFlags::default(),
        );
        SETTINGS.with(|c| c.set(None));
        LOCKSTEP.with(|c| c.set(false));
        out
    }

    fn differential(chain: Chain) {
        let _g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let before = stats();
        for seed in 0..30 {
            let w = world(chain, seed, 40);
            let serial = run(&w, MODES[0]).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            assert_eq!(serial.receipts.len(), 40);
            for mode in &MODES[1..] {
                let other = run(&w, *mode).unwrap_or_else(|e| panic!("seed {seed} {mode:?}: {e}"));
                let at = format!("seed {seed} mode {mode:?}");
                assert_eq!(serial.gas_used, other.gas_used, "{at}");
                assert_eq!(serial.receipts, other.receipts, "{at}");
                assert_eq!(serial.receipt_encodings, other.receipt_encodings, "{at}");
                assert_eq!(serial.state_root, other.state_root, "{at}");
                assert_eq!(serial.diff, other.diff, "{at}");
                assert_eq!(serial.codes, other.codes, "{at}");
                assert_eq!(serial.outputs, other.outputs, "{at}");
                assert_eq!(serial.halts, other.halts, "{at}");
                assert_eq!(serial.max_used, other.max_used, "{at}");
            }
        }
        let after = stats();
        // the workers ran, results were committed, and stale ones were refused
        assert!(after.speculated > before.speculated, "{after:?}");
        assert!(after.reused > before.reused + 50, "{before:?} {after:?}");
        assert!(
            after.conflicts > before.conflicts + 50,
            "{before:?} {after:?}"
        );
    }

    #[test]
    fn ethereum_blocks_match_serial() {
        differential(Chain::Ethereum);
    }

    #[test]
    fn xdc_blocks_match_serial() {
        differential(Chain::Xdc);
    }

    /// The node's default engine is evm2. The engine is process-wide, so this test runs itself in
    /// a process of its own.
    #[cfg(feature = "evm2-backend")]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the variable only tells the child process of this test that it is the child"
    )]
    fn evm2_blocks_match_serial() {
        const CHILD: &str = "XONE_PREWARM_EVM2_CHILD";
        if std::env::var_os(CHILD).is_some() {
            crate::engine2::set_backend(xone_evm::api::Engine::Evm2).expect("built");
            differential(Chain::Ethereum);
            differential(Chain::Xdc);
            return;
        }
        let exe = std::env::current_exe().expect("the test binary");
        let status = std::process::Command::new(exe)
            .args(["--exact", "prewarm::tests::evm2_blocks_match_serial"])
            .env(CHILD, "1")
            .status()
            .expect("the child runs");
        assert!(status.success());
    }

    /// An invalid block fails with the serial loop's error, and the workers are cancelled and
    /// joined each time.
    #[test]
    fn an_invalid_block_fails_as_serial_and_stops_the_workers() {
        let _g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        for seed in 0..100 {
            let mut w = world(Chain::Ethereum, seed, 40);
            let bad = 1 + usize::try_from(seed % 30).expect("small");
            // a nonce ahead of the sender, or one already used
            w.txs[bad].nonce = if seed % 2 == 0 {
                w.txs[bad].nonce + 5
            } else {
                99
            };
            let serial = run(&w, MODES[0]).map(|_| ()).expect_err("serial refuses");
            for mode in &MODES[1..] {
                let other = run(&w, *mode).map(|_| ()).expect_err("refused");
                assert_eq!(format!("{serial:?}"), format!("{other:?}"), "seed {seed}");
            }
        }
    }

    #[test]
    fn dropping_the_handle_cancels_workers_that_have_not_started() {
        let _g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        SETTINGS.with(|c| c.set(Some((2, true))));
        let state = State::new(1_000, true).expect("workers");
        drop(Warm(&state));
        assert!(state.cancel.load(Ordering::Relaxed));
        SETTINGS.with(|c| c.set(Some((0, true))));
        assert!(State::new(1_000, true).is_none(), "0 workers is off");
        SETTINGS.with(|c| c.set(None));
    }
}
