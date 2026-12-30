//! Cold `DiskFlat` storage reads with and without the absent-slot filter, on a copy of a datadir:
//! `XONE_SLOT_BENCH_DIR=<copy>/xone cargo test --release -p xone-sync --test slot_filter_bench -- --ignored --nocapture`.
//! It builds `slot-filter.bin` in that directory and drops the page cache of its database file
//! before every pass: run it on a copy only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    clippy::print_stdout
)]

use std::{
    path::Path,
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Instant,
};

use xone_db::{
    mdbx::{Env, T},
    slotfilter, B256,
};
use xone_state::FlatRead;
use xone_sync::mdbx::{diskflat::DiskFlat, slot_filter_head};

const READS: usize = 20_000;
const MB: u64 = 2;

/// (major page faults, bytes read from the device) of this process.
fn io() -> (u64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let majflt = stat.rsplit(')').next().unwrap().split_whitespace().nth(9);
    let io = std::fs::read_to_string("/proc/self/io").unwrap();
    let read = io.lines().find_map(|l| l.strip_prefix("read_bytes: "));
    (
        majflt.unwrap().parse().unwrap(),
        read.unwrap().parse().unwrap(),
    )
}

fn open(dir: &Path) -> Arc<Env> {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Arc::new(Env::open(&dir.join("chain.mdbx"), &names).unwrap())
}

#[test]
#[ignore = "needs a datadir copy"]
fn cold_absent_slot_reads() {
    let Some(dir) = std::env::var_os("XONE_SLOT_BENCH_DIR") else {
        return;
    };
    let dir = Path::new(&dir);
    let file = dir.join(slotfilter::FILE_NAME);
    let env = open(dir);
    let head = slot_filter_head(&env).unwrap();
    let t = Instant::now();
    let rows = env.build_slot_filter(&file, MB << 20, head).unwrap();
    println!(
        "{rows} storage rows, filter {MB} MiB built in {:?}",
        t.elapsed()
    );

    // present: every `rows / READS`-th row; absent: a slot never written of the same accounts
    let step = (rows as usize / READS).max(1);
    let (mut present, mut n) = (Vec::new(), 0usize);
    env.read()
        .unwrap()
        .scan_pages(T::HashedStorages, &[], None, 4096, |k, _| {
            if n % step == 0 && present.len() < READS {
                present.push((B256::from_slice(&k[..32]), B256::from_slice(&k[32..])));
            }
            n += 1;
            Ok(())
        })
        .unwrap();
    // any fixed, spread-out slot hashes do
    let absent: Vec<_> = present
        .iter()
        .enumerate()
        .map(|(i, (ha, _))| (*ha, alloy_primitives::keccak256((i as u64).to_be_bytes())))
        .collect();
    drop(env);

    for round in 1..=3 {
        for (name, mut keys) in [("absent", absent.clone()), ("present", present.clone())] {
            // not in key order, as execution asks
            keys.sort_by_key(|(a, s)| alloy_primitives::keccak256([a.0, s.0].concat()));
            for filter in [false, true] {
                let evict = std::process::Command::new("dd")
                    .arg(format!("if={}", dir.join("chain.mdbx/mdbx.dat").display()))
                    .args(["iflag=nocache", "count=0", "status=none"])
                    .status()
                    .unwrap();
                assert!(evict.success());
                let env = open(dir);
                if filter {
                    env.attach_slot_filter(&file, MB << 20, head).unwrap();
                }
                let flat = DiskFlat::with_caps(env, 1, 1);
                let (hits, fp) = (
                    slotfilter::HITS.load(Relaxed),
                    slotfilter::FALSE_POSITIVES.load(Relaxed),
                );
                let before = io();
                let mut ns: Vec<u64> = Vec::with_capacity(keys.len());
                let start = Instant::now();
                let mut zero = 0usize;
                for (ha, hs) in &keys {
                    let t = Instant::now();
                    zero += usize::from(flat.hashed_storage(*ha, *hs).is_zero());
                    ns.push(t.elapsed().as_nanos() as u64);
                }
                let wall = start.elapsed();
                let after = io();
                ns.sort_unstable();
                let hits = slotfilter::HITS.load(Relaxed) - hits;
                assert!(!flat.failed());
                // zero false negatives: every present slot read its value
                assert_eq!(zero == keys.len(), name == "absent");
                println!(
                    "round {round} {name:7} filter={filter:5} reads={} table_reads={} false_pos={} majflt={} read_MiB={:.1} wall_ms={} p50_ns={} p99_ns={}",
                    keys.len(),
                    keys.len() as u64 - hits,
                    slotfilter::FALSE_POSITIVES.load(Relaxed) - fp,
                    after.0 - before.0,
                    (after.1 - before.1) as f64 / f64::from(1 << 20),
                    wall.as_millis(),
                    ns[ns.len() / 2],
                    ns[ns.len() * 99 / 100],
                );
            }
        }
    }
}
