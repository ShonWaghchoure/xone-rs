#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--state.warm-start` periodic checkpoint: while the node runs, `hot-keys.bin` is written every
//! interval on its own thread. A process killed with SIGKILL writes nothing at its stop, so the
//! next start finds the last periodic file, whose head is at or below the head after start, and
//! fills the caches from it. The periodic write leaves the imported state as it is without it.

mod common;

use std::{
    path::Path,
    process::Command,
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::{
    observe::metrics::{WARM_START_CHECKPOINTS, WARM_START_IGNORED, WARM_START_KEYS},
    services::core::{now, Core, Opts},
    warm_keys,
};

const CHILD: &str = "XONE_WARM_CHECKPOINT_DIR";
const N: usize = 12;

fn open(dir: &Path, warm_start: bool) -> Core {
    let net = Network::Apothem;
    Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        dir,
        5,
        Opts {
            disk_state: true,
            warm_start,
            ..Opts::default()
        },
    )
    .unwrap()
}

fn import(core: &Core, blocks: &[xone_net::eth::Block], from: usize, to: usize) {
    for b in &blocks[from..=to] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
}

/// In the child process: import, start the periodic checkpoint, import more blocks so the file
/// trails the head, report, and wait to be killed. Never stops cleanly.
#[test]
fn child_periodic_checkpoint() {
    let Some(dir) = std::env::var_os(CHILD) else {
        return;
    };
    let dir = Path::new(&dir).join("xone");
    let blocks = vectors(N + 3);
    let core = Arc::new(open(&dir, true));
    import(&core, &blocks, 1, N - 4);
    core.start_warm_checkpoints(Duration::from_secs(3));
    let file = dir.join(warm_keys::FILE_NAME);
    let t0 = Instant::now();
    while !file.exists() {
        assert!(t0.elapsed() < Duration::from_secs(30), "no periodic file");
        std::thread::sleep(Duration::from_millis(20));
    }
    // the blocks after the checkpoint move the head past the file's head, as blocks imported
    // between the last periodic write and a crash do; the marker comes well before the next write
    import(&core, &blocks, N - 3, N);
    // a marker file, not stdout: the test harness does not pass the child's stdout through
    std::fs::write(
        dir.parent().unwrap().join("ready"),
        core.head().0.to_string(),
    )
    .unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[test]
fn a_restart_after_sigkill_warms_from_the_periodic_checkpoint() {
    let root = scratch("warm-checkpoint-kill");
    let dir = root.join("xone");
    let file = dir.join(warm_keys::FILE_NAME);
    let blocks = vectors(N + 3);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "child_periodic_checkpoint",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, &root)
        .spawn()
        .unwrap();
    let marker = root.join("ready");
    let t0 = Instant::now();
    while !marker.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "the child wrote no periodic checkpoint"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "the child exited early"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let ready: Option<u64> = std::fs::read_to_string(&marker).unwrap().parse().ok();
    let ready = ready.expect("the child died before its periodic checkpoint");
    assert_eq!(ready, N as u64);
    child.kill().unwrap(); // SIGKILL: no clean-stop write
    child.wait().unwrap();

    // the file the kill left is a periodic checkpoint at or below the head
    let k = warm_keys::HotKeys::decode(&std::fs::read(&file).unwrap()).unwrap();
    assert!(
        k.head_number < N as u64,
        "the file head {} is not behind the head {N}",
        k.head_number
    );
    assert_eq!(k.head_hash, blocks[k.head_number as usize].header.hash());
    assert!(!k.accounts.is_empty(), "the checkpoint names no account");
    let age = std::fs::metadata(&file).unwrap().modified().unwrap();
    let age = std::time::SystemTime::now().duration_since(age).unwrap();
    eprintln!(
        "periodic checkpoint at block {} of {N}, written {} ms before the restart",
        k.head_number,
        age.as_millis()
    );

    let ignored = WARM_START_IGNORED.load(Ordering::Relaxed);
    {
        let core = open(&dir, true);
        assert_eq!(core.head().0, N as u64);
        assert_eq!(
            WARM_START_IGNORED.load(Ordering::Relaxed),
            ignored,
            "the periodic file was ignored"
        );
        assert!(
            WARM_START_KEYS.load(Ordering::Relaxed) > 0,
            "no key was read into the caches"
        );
        assert_eq!(
            core.chain.with_store(|s| s.state_root()),
            blocks[N].header.state_root
        );
        let (h, body) = parts(&blocks[N + 1]);
        core.import(h, body, now()).unwrap();
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// The periodic checkpoint does not change what the import commits, and a clean stop still
/// writes the file at the head.
#[test]
fn periodic_checkpoints_leave_the_import_result_unchanged() {
    let blocks = vectors(N);
    let mut roots = Vec::new();
    for periodic in [false, true] {
        let root = scratch(if periodic {
            "warm-checkpoint-on"
        } else {
            "warm-checkpoint-off"
        });
        let dir = root.join("xone");
        let before = WARM_START_CHECKPOINTS.load(Ordering::Relaxed);
        let t0 = Instant::now();
        {
            let core = Arc::new(open(&dir, periodic));
            if periodic {
                core.start_warm_checkpoints(Duration::from_millis(50));
            }
            import(&core, &blocks, 1, N);
            if periodic {
                let t1 = Instant::now();
                while WARM_START_CHECKPOINTS.load(Ordering::Relaxed) == before {
                    assert!(t1.elapsed() < Duration::from_secs(30), "no checkpoint");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            roots.push(core.chain.with_store(|s| s.state_root()));
        }
        eprintln!(
            "import of {N} blocks, periodic checkpoint {periodic}: {} ms",
            t0.elapsed().as_millis()
        );
        if periodic {
            let k =
                warm_keys::HotKeys::decode(&std::fs::read(dir.join(warm_keys::FILE_NAME)).unwrap())
                    .unwrap();
            assert_eq!(k.head_number, N as u64, "the clean stop writes the head");
        } else {
            assert!(!dir.join(warm_keys::FILE_NAME).exists());
        }
        let _ = std::fs::remove_dir_all(&root);
    }
    assert_eq!(roots[0], roots[1]);
    assert_eq!(roots[0], blocks[N].header.state_root);
}
