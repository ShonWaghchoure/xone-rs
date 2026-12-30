//! The account trie of a `--state.disk` snap download, built while storage is still downloading.
//!
//! After the accounts (and the reconcile that follows them) the hashed account rows are the
//! leaves of the account trie, with the storage roots the proofs gave them. One thread reads
//! those rows a top-level nibble at a time and writes that nibble's `TrieNodes` rows. Storage
//! slots do not change the account leaves, so the build overlaps the storage download.
//!
//! Each of the 16 prefixes has a generation. A heal, a write, or a pivot move that changes an
//! account bumps the generation of its prefix. At verify only a prefix whose generation moved
//! is built again; the others keep the rows written during storage. The state root is still
//! checked against the pivot.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, PoisonError,
    },
    thread::JoinHandle,
    time::Instant,
};

use alloy_trie::nodes::RlpNode;
use xone_db::mdbx::{Env, MdbxError, T};
use xone_state::mpt::{ACCOUNT_PREFIX, STORAGE_PREFIX};

use super::trierows::{self, AccountNibble, AccountPrebuilt};

type R<V> = Result<V, MdbxError>;

/// Top-level nibbles of the account trie: one generation and one build each.
pub const PREFIXES: usize = 16;

fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The prefix of hashed account `ha`.
pub fn prefix_of(ha: &alloy_primitives::B256) -> usize {
    usize::from(ha[0] >> 4)
}

struct BuiltSlot {
    nibble: AccountNibble,
}

struct Shared {
    gens: [AtomicU64; PREFIXES],
    built: Mutex<[Option<BuiltSlot>; PREFIXES]>,
    root: Mutex<Option<alloy_primitives::B256>>,
    stop: AtomicBool,
    failed: AtomicBool,
    started: AtomicBool,
    finished: AtomicBool,
}

/// The one background builder of a download.
pub struct AccountPrebuild {
    env: Arc<Env>,
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl AccountPrebuild {
    /// A builder that has not started. [`Self::start`] runs it once the accounts are in.
    pub fn new(env: Arc<Env>) -> Self {
        Self {
            env,
            shared: Arc::new(Shared {
                gens: std::array::from_fn(|_| AtomicU64::new(1)),
                built: Mutex::new(std::array::from_fn(|_| None)),
                root: Mutex::new(None),
                stop: AtomicBool::new(false),
                failed: AtomicBool::new(false),
                started: AtomicBool::new(false),
                finished: AtomicBool::new(false),
            }),
            thread: Mutex::new(None),
        }
    }

    /// Starts the builder thread if it is not already running. A later storage phase starts it
    /// again once the previous pass has finished, but only when an account changed since (a
    /// pivot move). The pipelined download enters the storage phase twice over the same
    /// accounts: the second entry keeps the finished build.
    pub fn start(&self) {
        if self.shared.started.load(Ordering::SeqCst) {
            let idle = self.shared.finished.load(Ordering::Relaxed)
                || self.shared.failed.load(Ordering::Relaxed);
            if !idle || self.current() {
                return;
            }
            if let Some(t) = lock(&self.thread).take() {
                let _ = t.join();
            }
            self.shared.finished.store(false, Ordering::Relaxed);
            self.shared.failed.store(false, Ordering::Relaxed);
            self.shared.started.store(false, Ordering::SeqCst);
            lock(&self.shared.built).fill_with(|| None);
            lock(&self.shared.root).take();
        }
        if self.shared.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let env = self.env.clone();
        let shared = self.shared.clone();
        match std::thread::Builder::new()
            .name("snap-acct-trie".into())
            .spawn(move || work(&env, &shared))
        {
            Ok(t) => *lock(&self.thread) = Some(t),
            Err(e) => {
                self.shared.failed.store(true, Ordering::Relaxed);
                eprintln!(
                    "snap: account trie not built during storage ({e}); it is built at the verify step"
                );
            }
        }
    }

    /// Whether the last pass finished with every prefix, and no account changed since.
    fn current(&self) -> bool {
        let sh = &self.shared;
        let gens = self.gens_now();
        sh.finished.load(Ordering::Relaxed)
            && lock(&sh.root).is_some()
            && lock(&sh.built)
                .iter()
                .zip(gens)
                .all(|(b, g)| b.as_ref().is_some_and(|b| b.nibble.gen == g))
    }

    /// Account `ha` changed: its prefix is built again at verify.
    pub fn touch(&self, ha: &alloy_primitives::B256) {
        let i = prefix_of(ha);
        self.shared.gens[i].fetch_add(1, Ordering::Relaxed);
        lock(&self.shared.root).take();
    }

    /// Every account prefix is void (tables cleared, reconcile, heal, pivot move).
    pub fn touch_all(&self) {
        for g in &self.shared.gens {
            g.fetch_add(1, Ordering::Relaxed);
        }
        lock(&self.shared.built).fill_with(|| None);
        lock(&self.shared.root).take();
    }

    fn gens_now(&self) -> [u64; PREFIXES] {
        std::array::from_fn(|i| self.shared.gens[i].load(Ordering::Relaxed))
    }

    /// Waits for the builder to finish and gives what it wrote. Call at verify, after the
    /// slot writer settled. Does not abort a build that is still hashing.
    pub fn finish(&self) -> Option<AccountPrebuilt> {
        if let Some(t) = lock(&self.thread).take() {
            let _ = t.join();
        }
        if !self.shared.started.load(Ordering::Relaxed) {
            return None;
        }
        if self.shared.failed.load(Ordering::Relaxed) {
            return None;
        }
        if !self.shared.finished.load(Ordering::Relaxed) {
            return None;
        }
        let built = lock(&self.shared.built);
        let nibbles = std::array::from_fn(|i| built[i].as_ref().map(|b| b.nibble.clone()));
        drop(built);
        let gens = self.gens_now();
        let root = *lock(&self.shared.root);
        Some(AccountPrebuilt {
            root,
            nibbles,
            gens,
        })
    }

    fn stop(&self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(t) = lock(&self.thread).take() {
            let _ = t.join();
        }
    }
}

impl Drop for AccountPrebuild {
    fn drop(&mut self) {
        self.stop();
    }
}

fn current_gens(sh: &Shared) -> [u64; PREFIXES] {
    std::array::from_fn(|i| sh.gens[i].load(Ordering::Relaxed))
}

fn work(env: &Env, sh: &Shared) {
    let t = Instant::now();
    let r = build_all(env, sh);
    match r {
        Ok(n) => {
            eprintln!(
                "snap: account trie built during storage in {} ms ({n} prefixes)",
                t.elapsed().as_millis()
            );
            sh.finished.store(true, Ordering::Relaxed);
        }
        Err(e) => {
            if !sh.failed.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "snap: account trie not built during storage ({e}); it is built at the verify step"
                );
            }
        }
    }
}

fn build_all(env: &Env, sh: &Shared) -> R<usize> {
    {
        let tx = env.write()?;
        tx.del_range(T::TrieNodes, &[ACCOUNT_PREFIX], Some(&[STORAGE_PREFIX]))?;
        tx.commit()?;
    }
    let acct_min = trierows::min_leaves_for(&env.read()?)?;
    let empty = std::collections::BTreeMap::new();
    let mut refs: [Option<RlpNode>; PREFIXES] = std::array::from_fn(|_| None);
    let mut counts = [0usize; PREFIXES];
    let mut built_n = 0usize;
    for nib in 0u8..16 {
        if sh.stop.load(Ordering::Relaxed) {
            return Ok(built_n);
        }
        let i = usize::from(nib);
        let gen = sh.gens[i].load(Ordering::Relaxed);
        let (count, node, rows) = trierows::build_account_nibble(env, nib, acct_min, &empty)?;
        if sh.gens[i].load(Ordering::Relaxed) != gen {
            // a write landed while this prefix was hashed: leave it for verify
            std::thread::yield_now();
            continue;
        }
        trierows::write_account_nibble(env, nib, &rows)?;
        if sh.gens[i].load(Ordering::Relaxed) != gen {
            continue;
        }
        refs[i] = node.clone();
        counts[i] = count;
        lock(&sh.built)[i] = Some(BuiltSlot {
            nibble: AccountNibble {
                gen,
                node,
                leaves: count,
            },
        });
        built_n += 1;
        std::thread::yield_now();
    }
    if sh.stop.load(Ordering::Relaxed) {
        return Ok(built_n);
    }
    let gens = current_gens(sh);
    let built = lock(&sh.built);
    let all_current =
        (0..PREFIXES).all(|i| built[i].as_ref().is_some_and(|b| b.nibble.gen == gens[i]));
    drop(built);
    if !all_current {
        return Ok(built_n);
    }
    let mut root_rows = Vec::new();
    let root =
        trierows::join_account_nibbles(env, &refs, &counts, acct_min, &empty, &mut root_rows)?;
    if !root_rows.is_empty() {
        let tx = env.write()?;
        trierows::put_rows(&tx, &root_rows)?;
        tx.commit()?;
    }
    let gens_after = current_gens(sh);
    if gens_after == gens {
        *lock(&sh.root) = Some(root);
    }
    Ok(built_n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{keccak256, B256, U256};
    use xone_db::mdbx::T;
    use xone_state::Account;

    fn env() -> (tempfile::TempDir, Arc<Env>) {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        (dir, env)
    }

    fn put_accounts(env: &Env, n: u64) {
        let tx = env.write().unwrap();
        for i in 0..n {
            let ha = keccak256(i.to_be_bytes());
            let acc = Account {
                nonce: i,
                balance: U256::from(i + 1).into(),
                storage_root: alloy_trie::EMPTY_ROOT_HASH,
                code_hash: alloy_primitives::KECCAK256_EMPTY,
            };
            tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                .unwrap();
        }
        tx.commit().unwrap();
    }

    fn account_rows(env: &Env) -> usize {
        env.read()
            .unwrap()
            .range(T::TrieNodes, &[ACCOUNT_PREFIX], Some(&[STORAGE_PREFIX]))
            .unwrap()
            .len()
    }

    #[test]
    fn background_build_writes_account_trie_rows_and_matches_the_full_rebuild() {
        let (_dir, env) = env();
        put_accounts(&env, 128);
        let pre = AccountPrebuild::new(env.clone());
        pre.start();
        let built = pre.finish().expect("builder finished");
        assert!(built.all_clean(), "no account changed during the build");
        assert!(
            account_rows(&env) > 0,
            "the background build writes account trie rows before verify"
        );
        let want = trierows::rebuild_parallel(&env, 2).unwrap();
        assert_eq!(built.root, Some(want));
    }

    #[test]
    fn a_changed_account_dirties_only_its_prefix() {
        let (_dir, env) = env();
        put_accounts(&env, 128);
        let pre = AccountPrebuild::new(env.clone());
        pre.start();
        let first = pre.finish().expect("builder finished");
        assert!(first.all_clean());
        let ha = keccak256(3u64.to_be_bytes());
        let tx = env.write().unwrap();
        let acc = Account {
            nonce: 99,
            balance: U256::from(100u64).into(),
            storage_root: alloy_trie::EMPTY_ROOT_HASH,
            code_hash: alloy_primitives::KECCAK256_EMPTY,
        };
        tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
            .unwrap();
        tx.commit().unwrap();
        pre.touch(&ha);
        let after = AccountPrebuilt {
            root: first.root,
            nibbles: first.nibbles.clone(),
            gens: pre.gens_now(),
        };
        let dirty = after.dirty();
        let dirty_n = dirty.iter().filter(|d| **d).count();
        assert_eq!(dirty_n, 1, "only the prefix of the written account moved");
        assert!(dirty[prefix_of(&ha)]);
        assert!(!after.all_clean());
        let rebuilt = trierows::rebuild_dirty_account_prefixes(&env, &after).unwrap();
        assert_eq!(rebuilt.1, 1, "verify rebuilds the one dirty prefix");
        let want = trierows::rebuild_parallel(&env, 2).unwrap();
        assert_eq!(rebuilt.0, want);
        let _ = B256::ZERO;
    }

    #[test]
    fn a_second_start_keeps_a_current_build_and_replaces_a_changed_one() {
        let (_dir, env) = env();
        put_accounts(&env, 128);
        let pre = AccountPrebuild::new(env.clone());
        pre.start();
        let first = pre.finish().expect("builder finished");
        assert!(first.all_clean());

        // a pass writes the account rows, so with them removed the table shows whether one ran
        assert!(account_rows(&env) > 0);
        let tx = env.write().unwrap();
        tx.del_range(T::TrieNodes, &[ACCOUNT_PREFIX], Some(&[STORAGE_PREFIX]))
            .unwrap();
        tx.commit().unwrap();

        pre.start();
        let second = pre.finish().expect("the build is kept");
        assert_eq!(
            account_rows(&env),
            0,
            "a second storage phase over the same accounts must not build again"
        );
        assert!(second.all_clean());
        assert_eq!(second.root, first.root);

        put_accounts(&env, 129);
        pre.touch(&keccak256(128u64.to_be_bytes()));
        pre.start();
        let third = pre.finish().expect("builder finished");
        assert!(
            account_rows(&env) > 0,
            "a changed account starts a new pass"
        );
        assert!(third.all_clean());
        assert_ne!(third.root, first.root);
        let want = trierows::rebuild_parallel(&env, 2).unwrap();
        assert_eq!(third.root, Some(want));
    }
}
