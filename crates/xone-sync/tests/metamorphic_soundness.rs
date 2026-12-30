#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! Cross-configuration metamorphic soundness (extends the shrinking property tests of the
//! storage suites): one generated sequence of block commits, reorgs (an unwind, then blocks of
//! another branch) and reads (which close and reopen the datadir) runs on every storage
//! configuration: memory state, `--state.disk`, caches off and on, packed and previous-schema
//! `HashedStorages`. After every step the head, the canonical index, every receipt, every
//! account and storage read of every canonical block and the head proofs must agree across
//! configurations and with the model. A mismatch is shrunk by delta debugging to a minimal
//! failing sequence and written to a regression file, which later runs replay first.
//! Also: readers on their own live reader while the writer commits and reorgs, and a real
//! `SIGKILL` of a child process in the middle of the workload, followed by a restart.

use alloy_primitives::{Address, Bytes, B256, U256};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use xone_consensus::verify::Body;
use xone_db::{mdbx::T, segments::OsDir};
use xone_primitives::Header;
use xone_snap::rpcproof::{verify_account, verify_slot};
use xone_state::{
    trie::{state_root, storage_root},
    Account, MemFlat, StateDiff,
};
use xone_sync::{
    mdbx::{Config, MdbxStore},
    store::{Block, Record, Store, Unwound},
};

const ACCOUNTS: u64 = 24;
const CONTRACTS: u64 = 4;
const SLOTS: u64 = 12;
/// Fixed seeds and length of the CI mode (overridable for longer nightly runs).
const SEEDS: std::ops::Range<u64> = 0..4;
const STEPS: usize = 16;

#[allow(clippy::disallowed_methods)]
fn seed_range() -> std::ops::Range<u64> {
    let count = std::env::var_os("XONE_METAMORPHIC_SEEDS")
        .and_then(|v| v.to_str().and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(SEEDS.end);
    0..count.max(1)
}

#[allow(clippy::disallowed_methods)]
fn step_count() -> usize {
    std::env::var_os("XONE_METAMORPHIC_STEPS")
        .and_then(|v| v.to_str().and_then(|s| s.parse::<usize>().ok()))
        .unwrap_or(STEPS)
        .max(1)
}

type State = BTreeMap<Address, (U256, BTreeMap<B256, U256>)>;

fn addr(i: u64) -> Address {
    Address::from_word(B256::from(U256::from(i)))
}

fn slot(i: u64) -> B256 {
    B256::from(U256::from(i))
}

fn account(balance: U256, slots: &BTreeMap<B256, U256>) -> Account {
    Account {
        balance: balance.into(),
        storage_root: storage_root(slots.iter().map(|(k, v)| (*k, *v))),
        ..Default::default()
    }
}

fn root(s: &State) -> B256 {
    state_root(s.iter().map(|(a, (b, sl))| (*a, account(*b, sl))))
}

/// The diff of block `n` of branch `fork` on `s`, applied to it.
fn step(s: &mut State, n: u64, fork: u64) -> StateDiff {
    let mut d = StateDiff::default();
    let seed = n * 7 + fork * 1_000_003;
    let mut touched: Vec<u64> = if n == 1 {
        (1..=ACCOUNTS).collect()
    } else {
        vec![
            seed % ACCOUNTS + 1,
            seed * 31 % ACCOUNTS + 1,
            seed % CONTRACTS + 1,
        ]
    };
    // a contract destroyed every 9th block of a branch; a later write creates it again
    if n.is_multiple_of(9) {
        let a = addr(n / 9 % CONTRACTS + 1);
        touched.retain(|i| addr(*i) != a);
        if s.remove(&a).is_some() {
            d.accounts.insert(a, None);
        }
    }
    for i in touched {
        let a = addr(i);
        let e = s.entry(a).or_default();
        e.0 = U256::from(seed + i);
        d.accounts.insert(a, Some(Account::default()));
        if i <= CONTRACTS {
            let writes: Vec<u64> = if n == 1 {
                (1..=SLOTS).collect()
            } else {
                vec![seed % SLOTS + 1, seed * 13 % SLOTS + 1]
            };
            for k in writes {
                let v = if (seed + k).is_multiple_of(5) {
                    U256::ZERO
                } else {
                    U256::from(seed * 3 + k)
                };
                if v.is_zero() {
                    e.1.remove(&slot(k));
                } else {
                    e.1.insert(slot(k), v);
                }
                d.storage.insert((a, slot(k)), v);
            }
        }
    }
    for (a, (b, sl)) in s.iter() {
        if d.accounts.contains_key(a) || d.storage.keys().any(|(x, _)| x == a) {
            d.accounts.insert(*a, Some(account(*b, sl)));
        }
    }
    d
}

/// splitmix64: the same sequence on every platform.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Commit the next block; the branch id salts the block, so a commit after an unwind with
    /// another id is a block of another branch (a reorg target).
    Commit(u8),
    /// Unwind this many blocks (block 0 stays).
    Unwind(u8),
    /// Close and reopen the datadir, then read.
    Read,
}

impl Step {
    fn text(self) -> String {
        match self {
            Step::Commit(b) => format!("C{b}"),
            Step::Unwind(k) => format!("U{k}"),
            Step::Read => "R".into(),
        }
    }

    fn parse(t: &str) -> Option<Self> {
        match t.split_at_checked(1)? {
            ("C", b) => b.parse().ok().map(Step::Commit),
            ("U", k) => k.parse().ok().map(Step::Unwind),
            ("R", "") => Some(Step::Read),
            _ => None,
        }
    }

    /// Smaller values of this step, tried by the shrinker.
    fn simpler(self) -> Vec<Self> {
        match self {
            Step::Commit(b) if b > 0 => vec![Step::Commit(0)],
            Step::Unwind(k) if k > 1 => vec![Step::Unwind(1)],
            _ => vec![],
        }
    }
}

fn generate(seed: u64, len: usize) -> Vec<Step> {
    let mut rng = Rng(seed ^ 0x7148);
    let mut branch = 0u8;
    (0..len)
        .map(|i| match if i == 0 { 0 } else { rng.below(10) } {
            0..=5 => {
                if rng.below(3) == 0 {
                    branch = (branch + 1 + u8::try_from(rng.below(2)).unwrap()) % 4;
                }
                Step::Commit(branch)
            }
            6..=7 => Step::Unwind(u8::try_from(rng.below(3)).unwrap() + 1),
            _ => Step::Read,
        })
        .collect()
}

fn text(seq: &[Step]) -> String {
    seq.iter().map(|s| s.text()).collect::<Vec<_>>().join(" ")
}

fn parse(line: &str) -> Vec<Step> {
    line.split_whitespace().filter_map(Step::parse).collect()
}

#[derive(Clone, Copy, Debug)]
struct Cfg {
    name: &'static str,
    disk: bool,
    cache_mb: u32,
    trie_cache_mb: u32,
    previous_schema: bool,
}

const CFGS: [Cfg; 5] = [
    Cfg {
        name: "memory",
        disk: false,
        cache_mb: 0,
        trie_cache_mb: 0,
        previous_schema: false,
    },
    Cfg {
        name: "memory+trie-cache",
        disk: false,
        cache_mb: 64,
        trie_cache_mb: 16,
        previous_schema: false,
    },
    Cfg {
        name: "disk",
        disk: true,
        cache_mb: 0,
        trie_cache_mb: 0,
        previous_schema: false,
    },
    Cfg {
        name: "disk+cache",
        disk: true,
        cache_mb: 64,
        trie_cache_mb: 16,
        previous_schema: false,
    },
    Cfg {
        name: "disk+previous-schema",
        disk: true,
        cache_mb: 0,
        trie_cache_mb: 0,
        previous_schema: true,
    },
];

fn open(dir: &Path, c: Cfg) -> MdbxStore<OsDir> {
    let cfg = Config {
        retention: 256,
        per_file: 100_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: c.disk,
        cache_mb: c.cache_mb,
        trie_cache_mb: c.trie_cache_mb,
        geometry: Default::default(),
    };
    let mut s = MdbxStore::open_with_compat(
        &dir.join("chain.mdbx"),
        OsDir::open(dir).unwrap(),
        cfg,
        c.previous_schema,
    )
    .unwrap();
    xone_sync::chain::resume::resume(&mut s).unwrap();
    s
}

/// The model's chain: every block ever committed, by hash, and the canonical list.
#[derive(Clone, Default)]
struct Model {
    blocks: BTreeMap<B256, (Header, State, u8)>,
    canon: Vec<B256>,
}

impl Model {
    fn head(&self) -> (u64, B256) {
        let h = *self.canon.last().unwrap();
        (self.blocks[&h].0.number, h)
    }
}

/// What one configuration reports; equal observations mean equivalent configurations.
type Obs = Vec<String>;

struct Run {
    cfg: Cfg,
    dir: PathBuf,
    store: Option<MdbxStore<OsDir>>,
    model: Model,
}

fn receipt(n: u64, fork: u8) -> Bytes {
    Bytes::from(format!("receipt-{n}-{fork}").into_bytes())
}

impl Run {
    fn store(&self) -> &MdbxStore<OsDir> {
        self.store.as_ref().unwrap()
    }

    fn store_mut(&mut self) -> &mut MdbxStore<OsDir> {
        self.store.as_mut().unwrap()
    }

    fn new(cfg: Cfg, dir: &Path) -> Self {
        let mut store = open(dir, cfg);
        let genesis = Header {
            state_root: root(&State::new()),
            gas_limit: 8_000_000,
            ..Default::default()
        };
        store
            .init_anchor(genesis.clone(), MemFlat::default())
            .unwrap();
        let mut model = Model::default();
        let h = genesis.hash();
        model.blocks.insert(h, (genesis, State::new(), 0));
        model.canon.push(h);
        Self {
            cfg,
            dir: dir.to_path_buf(),
            store: Some(store),
            model,
        }
    }

    /// Opens an existing datadir; the model is rebuilt by the caller replaying the steps.
    fn reopen_existing(cfg: Cfg, dir: &Path) -> MdbxStore<OsDir> {
        open(dir, cfg)
    }

    fn reopen(&mut self) {
        drop(self.store.take());
        self.store = Some(open(&self.dir, self.cfg));
    }

    fn apply(&mut self, s: Step) -> Result<(), String> {
        match s {
            Step::Commit(b) => self.commit(b),
            Step::Unwind(k) => {
                let head = u64::try_from(self.model.canon.len()).unwrap() - 1;
                if head > 0 {
                    let to = head.saturating_sub(u64::from(k));
                    self.store_mut()
                        .unwind_to(to, Unwound::Keep)
                        .map_err(|e| format!("unwind to {to}: {e}"))?;
                    self.model.canon.truncate(usize::try_from(to).unwrap() + 1);
                }
                Ok(())
            }
            Step::Read => {
                self.reopen();
                Ok(())
            }
        }
    }

    fn commit(&mut self, b: u8) -> Result<(), String> {
        let (hn, parent) = self.model.head();
        let n = hn + 1;
        let pstate = self.model.blocks[&parent].1.clone();
        let fork = b;
        let mut state = pstate;
        let diff = step(&mut state, n, u64::from(fork));
        let h = Header {
            number: n,
            parent_hash: parent,
            state_root: root(&state),
            gas_limit: 8_000_000,
            timestamp: n * 16 + u64::from(fork),
            ..Default::default()
        };
        let rec = Record {
            block: Block::new(h.clone(), Body::default()),
            receipts: vec![receipt(n, fork)],
            diff,
            aux: Default::default(),
            codes: Default::default(),
        };
        self.store_mut()
            .commit_block(&rec, None)
            .map_err(|e| format!("{}: commit {n}/{fork}: {e}", self.cfg.name))?;
        let hash = h.hash();
        self.model.blocks.insert(hash, (h, state, fork));
        self.model.canon.push(hash);
        Ok(())
    }

    /// Head, canonical index, receipts, state reads of every canonical block, head proofs.
    fn observe(&self) -> Result<Obs, String> {
        let name = self.cfg.name;
        let mut out = Vec::new();
        let (n, h) = self.store().head();
        if (n, h) != self.model.head() {
            return Err(format!(
                "{name}: head {n} {h}, model {:?}",
                self.model.head()
            ));
        }
        out.push(format!("head {n} {h}"));
        for (i, want) in self.model.canon.iter().enumerate() {
            let i = u64::try_from(i).unwrap();
            let got = self.store().canonical_hash(i);
            if got != Some(*want) {
                return Err(format!("{name}: canonical {i}: {got:?}, model {want}"));
            }
            let (_, state, fork) = &self.model.blocks[want];
            let rec = self.store().record(*want).map(|r| r.receipts);
            if i > 0 && rec != Some(vec![receipt(i, *fork)]) {
                return Err(format!("{name}: receipts {i}: {rec:?}"));
            }
            out.push(format!("receipts {i} {rec:?}"));
            let view = self
                .store()
                .state_at(*want)
                .map_err(|e| format!("{name}: state_at {i}: {e:?}"))?;
            for x in 1..=ACCOUNTS + 1 {
                let a = addr(x);
                let got = view.account(a);
                let want_acc = state.get(&a).map(|(b, sl)| account(*b, sl));
                if got != want_acc {
                    return Err(format!(
                        "{name}: block {i} account {a}: {got:?}, model {want_acc:?}"
                    ));
                }
                out.push(format!("acct {i} {a} {got:?}"));
                for k in (1..=SLOTS).chain(40..42) {
                    let v = view.storage(a, slot(k));
                    let w = state
                        .get(&a)
                        .and_then(|(_, sl)| sl.get(&slot(k)).copied())
                        .unwrap_or(U256::ZERO);
                    if v != w {
                        return Err(format!("{name}: block {i} {a} slot {k}: {v}, model {w}"));
                    }
                    out.push(format!("slot {i} {a} {k} {v}"));
                }
            }
        }
        // head proofs: the same account, values and verified nodes on every configuration
        let (hdr, state, _) = &self.model.blocks[&h];
        let targets: Vec<_> = (1..=ACCOUNTS + 1)
            .map(|i| {
                let keys = if i <= CONTRACTS {
                    (1..=SLOTS).map(slot).collect()
                } else {
                    vec![]
                };
                (addr(i), keys)
            })
            .collect();
        let proofs = if self.store().disk_state() {
            self.store()
                .disk_proofs_at(n, hdr.state_root, &targets, &Default::default())
                .map_err(|e| e.to_string())?
                .map(|(v, _)| v)
        } else {
            self.store()
                .mem_proofs_at(h, hdr.state_root, &targets, &AtomicBool::new(false))
                .map_err(|e| e.to_string())?
        };
        let proofs = proofs.ok_or_else(|| format!("{name}: no head proof at {n}"))?;
        for (a, p) in proofs {
            let want = state.get(&a).map(|(b, sl)| account(*b, sl));
            if p.account != want {
                return Err(format!(
                    "{name}: proof account {a}: {:?} vs {want:?}",
                    p.account
                ));
            }
            verify_account(hdr.state_root, a, want.as_ref(), &p.account_proof)
                .map_err(|e| format!("{name}: account proof {a}: {e}"))?;
            for (k, v, nodes) in &p.storage {
                let w = state
                    .get(&a)
                    .and_then(|(_, sl)| sl.get(k).copied())
                    .unwrap_or(U256::ZERO);
                if *v != w {
                    return Err(format!("{name}: proof slot {a} {k}: {v} vs {w}"));
                }
                if p.storage_root != storage_root([]) {
                    verify_slot(p.storage_root, *k, *v, nodes)
                        .map_err(|e| format!("{name}: slot proof {a}: {e}"))?;
                }
            }
            out.push(format!("proof {a} {:?} {}", p.account, p.storage_root));
        }
        Ok(out)
    }
}

/// Runs `seq` on every configuration; `Ok` when all agree with the model after every step.
fn check(seq: &[Step], fault: bool) -> Result<(), String> {
    let dirs: Vec<_> = CFGS
        .iter()
        .map(|_| {
            tempfile::Builder::new()
                .prefix("xone-metamorphic")
                .tempdir()
                .unwrap()
        })
        .collect();
    let mut runs: Vec<Run> = CFGS
        .iter()
        .zip(&dirs)
        .map(|(c, d)| Run::new(*c, d.path()))
        .collect();
    for (i, s) in seq.iter().enumerate() {
        for r in &mut runs {
            r.apply(*s)
                .map_err(|e| format!("step {i} {}: {e}", s.text()))?;
        }
        // seeded fault: the disk configuration without caches reports one extra read after an
        // unwind of one block followed by a commit on another branch
        let reorg_commit =
            i > 0 && seq[i - 1] == Step::Unwind(1) && matches!(s, Step::Commit(b) if *b != 0);
        let mut obs = Vec::new();
        for r in &runs {
            let mut o = r
                .observe()
                .map_err(|e| format!("step {i} {}: {e}", s.text()))?;
            if fault && reorg_commit && r.cfg.name == "disk" {
                o.push("seeded fault".into());
            }
            obs.push(o);
        }
        for (k, o) in obs.iter().enumerate().skip(1) {
            if *o != obs[0] {
                let at = o
                    .iter()
                    .zip(&obs[0])
                    .position(|(a, b)| a != b)
                    .unwrap_or(o.len().min(obs[0].len()));
                return Err(format!(
                    "step {i} {}: {} differs from {}: {:?} vs {:?}",
                    s.text(),
                    runs[k].cfg.name,
                    runs[0].cfg.name,
                    o.get(at),
                    obs[0].get(at)
                ));
            }
        }
    }
    Ok(())
}

/// Delta debugging: drop chunks, then single steps, then simplify values, while it still fails.
fn shrink(seq: &[Step], fails: &dyn Fn(&[Step]) -> bool) -> Vec<Step> {
    let mut cur = seq.to_vec();
    let mut chunks = 2;
    while cur.len() >= 2 {
        let size = cur.len().div_ceil(chunks);
        let mut reduced = false;
        for c in 0..chunks {
            let (lo, hi) = (c * size, ((c + 1) * size).min(cur.len()));
            if lo >= hi {
                continue;
            }
            let cand: Vec<Step> = cur[..lo].iter().chain(&cur[hi..]).copied().collect();
            if !cand.is_empty() && fails(&cand) {
                cur = cand;
                reduced = true;
                break;
            }
        }
        if reduced {
            chunks = (chunks - 1).max(2);
        } else {
            if chunks >= cur.len() {
                break;
            }
            chunks = (chunks * 2).min(cur.len());
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..cur.len() {
            for s in cur[i].simpler() {
                let mut cand = cur.clone();
                cand[i] = s;
                if fails(&cand) {
                    cur = cand;
                    changed = true;
                }
            }
        }
    }
    cur
}

fn regression_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/metamorphic_soundness.regressions")
}

fn regressions() -> Vec<Vec<Step>> {
    match std::fs::read_to_string(regression_path()) {
        Ok(t) => t
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(parse)
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => panic!("reading {}: {e}", regression_path().display()),
    }
}

/// Appends the minimal sequence to the regression file (`XONE_METAMORPHIC_REGRESSION_OUT`,
/// else the checked-in file's path is only read, and the copy goes to the temp dir).
#[allow(clippy::disallowed_methods)]
fn save_regression(seq: &[Step]) -> PathBuf {
    let p = std::env::var_os("XONE_METAMORPHIC_REGRESSION_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("metamorphic_soundness.regressions"));
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
        .unwrap();
    writeln!(f, "{}", text(seq)).unwrap();
    p
}

fn check_or_shrink(seq: &[Step], label: &str) {
    if let Err(e) = check(seq, false) {
        let min = shrink(seq, &|s| check(s, false).is_err());
        let p = save_regression(&min);
        panic!(
            "{label}: {e}\nsequence: {}\nminimal failing sequence ({} of {} steps): {}\nsaved to {}",
            text(seq),
            min.len(),
            seq.len(),
            text(&min),
            p.display()
        );
    }
}

#[test]
fn every_configuration_agrees_on_generated_blocks_reorgs_and_reads() {
    for seq in regressions() {
        check_or_shrink(&seq, "regression");
    }
    let seeds = seed_range();
    let steps = step_count();
    for seed in seeds.clone() {
        check_or_shrink(&generate(seed, steps), &format!("seed {seed}"));
    }
    let dp = tempfile::tempdir().unwrap();
    let dq = tempfile::tempdir().unwrap();
    let packed = Run::new(CFGS[2], dp.path());
    let prev = Run::new(CFGS[4], dq.path());
    assert!(
        packed.store().env().hs_packed(),
        "a new datadir packs HashedStorages"
    );
    assert!(
        prev.store().env().hs_packed(),
        "schema 11, the previous schema, packs HashedStorages"
    );
    let marker = prev
        .store()
        .env()
        .read()
        .unwrap()
        .get(T::Meta, b"schema")
        .unwrap()
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
    assert_eq!(
        marker,
        Some(11),
        "--db.compat-schema previous keeps a new datadir at schema 11"
    );
    println!(
        "{} seeds x {steps} steps on {} configurations: {}",
        seeds.count(),
        CFGS.len(),
        CFGS.iter().map(|c| c.name).collect::<Vec<_>>().join(", ")
    );
}

#[test]
fn a_seeded_fault_in_one_configuration_is_found_and_shrunk() {
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("regressions");
    let (seed, seq) = SEEDS
        .map(|s| (s, generate(s, STEPS)))
        .find(|(_, seq)| check(seq, true).is_err())
        .expect("the seeded fault is found");
    let min = shrink(&seq, &|s| check(s, true).is_err());
    assert!(
        check(&min, true).is_err(),
        "the shrunk sequence still fails"
    );
    assert!(
        min.len() < seq.len(),
        "shrunk from {} to {}",
        seq.len(),
        min.len()
    );
    for i in 0..min.len() {
        let cand: Vec<Step> = min
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, s)| *s)
            .collect();
        assert!(
            check(&cand, true).is_ok(),
            "step {i} of {} is removable",
            text(&min)
        );
    }
    std::fs::write(&file, format!("{}\n", text(&min))).unwrap();
    let replay = parse(&std::fs::read_to_string(&file).unwrap());
    assert_eq!(
        replay, min,
        "the regression file replays the minimal sequence"
    );
    assert!(check(&replay, true).is_err());
    assert!(check(&min, false).is_ok(), "without the fault it passes");
    println!(
        "seeded fault found at seed {seed}: {} steps shrunk to {}: {}",
        seq.len(),
        min.len(),
        text(&min)
    );
}

/// Readers on their own live reader while the writer commits and reorgs: each read runs in one
/// read transaction, so the head, the header and every account and slot it sees belong to one
/// committed state, never a mix of two.
#[test]
fn concurrent_readers_see_one_committed_state() {
    for cfg in [CFGS[0], CFGS[2]] {
        let dir = tempfile::tempdir().unwrap();
        let mut w = Run::new(cfg, dir.path());
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let rx = Arc::new(std::sync::Mutex::new(rx));
        for _ in 0..3 {
            tx.send(w.store().reader()).unwrap();
        }
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let (readers_rx, stop) = (rx.clone(), Arc::clone(&stop));
                std::thread::spawn(move || {
                    let r = readers_rx.lock().unwrap().recv().unwrap();
                    let mut reads = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let n = r
                            .env()
                            .read()
                            .unwrap()
                            .get(T::Meta, xone_db::MANIFEST_KEY)
                            .unwrap()
                            .and_then(|b| xone_db::Manifest::decode(&b).ok())
                            .map(|m| m.head_number);
                        let Some(n) = n else {
                            continue;
                        };
                        let Ok(Some(h)) = r.hash(n) else {
                            continue;
                        };
                        // the manifest, the canonical hash and the header are three reads: a commit
                        // or unwind between them can move the head, so a header that is not there
                        // any more is skipped, not a failure
                        let Ok(Some(hdr)) = r.header(n) else {
                            continue;
                        };
                        if hdr.hash() != h {
                            continue;
                        }
                        let mut seen: Option<Vec<(Address, Account)>> = None;
                        let ok = r
                            .with_committed_state(n, h, &mut |st| {
                                let mut s = Vec::new();
                                for i in 1..=ACCOUNTS {
                                    let a = addr(i);
                                    if let Some(acc) = st.account(a) {
                                        let sr = storage_root(
                                            (1..=SLOTS)
                                                .map(|k| (slot(k), st.storage(a, slot(k))))
                                                .filter(|(_, v)| !v.is_zero()),
                                        );
                                        assert_eq!(
                                            sr, acc.storage_root,
                                            "{}: slots of {a} at {n} are not the account's",
                                            cfg.name
                                        );
                                        s.push((a, acc));
                                    }
                                }
                                seen = Some(s);
                            })
                            .unwrap();
                        if let (true, Some(s)) = (ok, seen) {
                            assert_eq!(
                                state_root(s),
                                hdr.state_root,
                                "{}: read at {n} {h} mixes states",
                                cfg.name
                            );
                            reads += 1;
                        }
                    }
                    reads
                })
            })
            .collect();
        for s in generate(7, 60).into_iter().filter(|s| *s != Step::Read) {
            w.apply(s).unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        let total: u64 = readers.into_iter().map(|t| t.join().unwrap()).sum();
        assert!(total > 0, "{}: readers saw no committed state", cfg.name);
        println!(
            "{}: {total} concurrent reads, each one committed state",
            cfg.name
        );
    }
}

const CHILD: &str = "XONE_METAMORPHIC_KILL_DIR";
const PROGRESS: &str = "kill-progress";

/// The kill workload: commits and reorgs, no reads.
fn kill_workload() -> Vec<Step> {
    generate(11, 36)
        .into_iter()
        .filter(|s| *s != Step::Read)
        .collect()
}

fn read_progress(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join(PROGRESS))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn write_progress(dir: &Path, next: usize) {
    std::fs::write(dir.join("kill-progress.tmp"), next.to_string()).unwrap();
    std::fs::rename(dir.join("kill-progress.tmp"), dir.join(PROGRESS)).unwrap();
}

/// In the child process: open (or reopen) the datadir, replay the finished steps into the model,
/// run the rest, and record the next step after each one. Never exits cleanly.
#[test]
#[allow(clippy::disallowed_methods)]
fn kill_child() {
    let Some(dir) = std::env::var_os(CHILD) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let cfg = CFGS[2];
    let seq = kill_workload();
    let mut run = if dir.join("chain.mdbx").exists() {
        reopen_killed(cfg, &dir, &seq)
    } else {
        Run::new(cfg, &dir)
    };
    let from = read_progress(&dir);
    let out = std::io::stdout();
    for (i, s) in seq.iter().enumerate().skip(from) {
        run.apply(*s).unwrap();
        write_progress(&dir, i + 1);
        let (n, h) = run.store().head();
        writeln!(out.lock(), "step {} head {n} {h}", i + 1).unwrap();
        out.lock().flush().unwrap();
    }
    writeln!(out.lock(), "done").unwrap();
    out.lock().flush().unwrap();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Reopens a killed datadir and replays the steps the progress file says finished. A step that
/// was cut in the middle leaves the head before or after it; the progress file is written after
/// the step returns, so a cut step is replayed: a commit whose block is already canonical is
/// skipped by comparing heads.
fn reopen_killed(cfg: Cfg, dir: &Path, seq: &[Step]) -> Run {
    let store = Run::reopen_existing(cfg, dir);
    let genesis_hash = store.canonical_hash(0).unwrap();
    let mut model = Model::default();
    let g = store.header(genesis_hash).unwrap();
    model.blocks.insert(genesis_hash, (g, State::new(), 0));
    model.canon.push(genesis_hash);
    let mut run = Run {
        cfg,
        dir: dir.to_path_buf(),
        store: Some(store),
        model,
    };
    let done = read_progress(dir);
    for s in seq.iter().take(done) {
        replay_step(&mut run, *s);
    }
    // a step cut after it was applied but before the progress file: detect by head
    if let Some(s) = seq.get(done) {
        let before = run.model.head();
        let mut probe = run.model.clone();
        let _ = &mut probe;
        let mut copy = Model {
            blocks: run.model.blocks.clone(),
            canon: run.model.canon.clone(),
        };
        model_step(&mut copy, *s);
        let actual = run.store().head();
        if actual == copy.head() && actual != before {
            run.model = copy;
            write_progress(dir, done + 1);
        } else if actual != before {
            panic!("recovered head {actual:?} is neither side of step {done} {s:?}");
        }
    }
    run
}

fn replay_step(run: &mut Run, s: Step) {
    match s {
        Step::Commit(_) => {
            // the block is already stored: only the model moves
            let mut m = Model {
                blocks: run.model.blocks.clone(),
                canon: run.model.canon.clone(),
            };
            model_step(&mut m, s);
            run.model = m;
        }
        Step::Unwind(_) => {
            let mut m = Model {
                blocks: run.model.blocks.clone(),
                canon: run.model.canon.clone(),
            };
            model_step(&mut m, s);
            run.model = m;
        }
        Step::Read => {}
    }
}

/// The model side of a step, without touching the store. Commits rebuild the block.
fn model_step(m: &mut Model, s: Step) {
    match s {
        Step::Commit(b) => {
            let h = *m.canon.last().unwrap();
            let (hdr, pstate, _) = m.blocks[&h].clone();
            let n = hdr.number + 1;
            let mut state = pstate;
            step(&mut state, n, u64::from(b));
            let nh = Header {
                number: n,
                parent_hash: h,
                state_root: root(&state),
                gas_limit: 8_000_000,
                timestamp: n * 16 + u64::from(b),
                ..Default::default()
            };
            let hash = nh.hash();
            m.blocks.insert(hash, (nh, state, b));
            m.canon.push(hash);
        }
        Step::Unwind(k) => {
            let head = u64::try_from(m.canon.len()).unwrap() - 1;
            if head > 0 {
                let to = head.saturating_sub(u64::from(k));
                m.canon.truncate(usize::try_from(to).unwrap() + 1);
            }
        }
        Step::Read => {}
    }
}

/// Heads of the uninterrupted workload after each step, and the final observation.
fn uninterrupted() -> (Vec<(u64, B256)>, Obs) {
    let dir = tempfile::tempdir().unwrap();
    let mut run = Run::new(CFGS[2], dir.path());
    let mut heads = Vec::new();
    for s in kill_workload() {
        run.apply(s).unwrap();
        heads.push(run.store().head());
    }
    (heads, run.observe().unwrap())
}

fn spawn_child(dir: &Path) -> std::process::Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["kill_child", "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Real `SIGKILL` in the middle of a workload of commits and reorgs, at seeded steps: the child
/// process is killed after it reports a step, the datadir is reopened with no help, the recovered
/// head is one the uninterrupted run published (the last reported step, or the one in flight),
/// its state, receipts and canonical index agree with the model, and a restarted child finishes
/// the workload with the same result as the uninterrupted run.
#[test]
fn sigkill_during_reorgs_recovers_and_matches_an_uninterrupted_run() {
    let (heads, want) = uninterrupted();
    let seq = kill_workload();
    let mut kills = 0;
    for seed in 0..3u64 {
        let dir = tempfile::tempdir().unwrap();
        let mut rng = Rng(seed ^ 0x5117);
        let mut reported = 0usize;
        for _round in 0..2 {
            let mut child = spawn_child(dir.path());
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            let target = reported + 2 + usize::try_from(rng.below(5)).unwrap();
            let mut finished = false;
            while let Some(Ok(l)) = lines.next() {
                if l == "done" {
                    finished = true;
                    break;
                }
                if let Some(rest) = l.strip_prefix("step ") {
                    reported = rest.split_whitespace().next().unwrap().parse().unwrap();
                    if reported >= target && reported < seq.len() {
                        break;
                    }
                }
            }
            if finished || reported >= seq.len() {
                child.kill().unwrap();
                child.wait().unwrap();
                break;
            }
            child.kill().unwrap(); // SIGKILL
            let status = child.wait().unwrap();
            assert!(!status.success(), "the child was killed");
            kills += 1;
            // reopen with no help and check the recovered head
            let run = reopen_killed(CFGS[2], dir.path(), &seq);
            let head = run.store().head();
            let progress = read_progress(dir.path());
            let ok_heads: Vec<(u64, B256)> =
                heads[progress.saturating_sub(1)..(progress + 1).min(heads.len())].to_vec();
            let before = if progress == 0 {
                None
            } else {
                Some(heads[progress - 1])
            };
            assert!(
                ok_heads.contains(&head) || Some(head) == before || progress == 0,
                "seed {seed}: recovered head {head:?} not published around step {progress}: {ok_heads:?}"
            );
            run.observe()
                .unwrap_or_else(|e| panic!("seed {seed}: recovered datadir: {e}"));
            reported = progress;
            drop(run);
        }
        // finish the workload in one last child, unkilled
        let mut child = spawn_child(dir.path());
        let mut lines = Vec::new();
        for l in BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok)
        {
            let done = l == "done";
            lines.push(l);
            if done {
                break;
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(lines.iter().any(|l| l == "done"), "seed {seed}: {lines:?}");
        let run = reopen_killed(CFGS[2], dir.path(), &seq);
        assert_eq!(
            read_progress(dir.path()),
            seq.len(),
            "seed {seed}: all steps"
        );
        let got = run.observe().unwrap();
        assert_eq!(
            got, want,
            "seed {seed}: final state differs from the uninterrupted run"
        );
    }
    assert!(kills >= 3, "only {kills} kills");
    println!("{kills} SIGKILLs during commits and reorgs, each restart consistent, final state equals the uninterrupted run");
}
