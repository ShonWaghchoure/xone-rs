//! Stream a snapshot's 256 shards and print the state root. The shard files are read with a fetch command that
//! prints a file to stdout (for example `ssh <host> cat`), so nothing is stored locally. Storage streams are
//! consumed as they arrive; one above 1 GB is read in several passes (a shard can hold one very large contract).
//! Usage: `state_root <snapshot dir> <first shard> <last shard> <fetch command and arguments...>`; a local run
//! can use `cat`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
use std::io::Read;
use std::process::{Child, Command, Stdio};
use xone_monad_triedb::snapshot::{read_verified_bytes, SnapshotError};
use xone_monad_triedb::stateroot::{shard_leaves_streamed, StateRoot};

/// Slots are about 80 bytes on disk and 80 in memory: one pass per GB keeps memory near 1 GB.
const PASS_BYTES: u64 = 1 << 30;

fn run(cmd: &[String], path: &str) -> Command {
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..]).arg(path);
    c
}

fn fetch(cmd: &[String], path: &str) -> Vec<u8> {
    for attempt in 1..=4 {
        let out = run(cmd, path).output().expect("run fetch command");
        if out.status.success() {
            return out.stdout;
        }
        eprintln!(
            "fetch {path} failed (try {attempt}): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    panic!("fetch {path} failed");
}

/// Hashes what passes through and checks it against the sidecar at the end of the stream.
struct Checked {
    child: Child,
    hash: blake3::Hasher,
    want: String,
    bytes: std::rc::Rc<std::cell::Cell<u64>>,
}

impl Read for Checked {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.child.stdout.as_mut().unwrap().read(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes.set(self.bytes.get() + u64::try_from(n).unwrap());
        if n == 0 && !buf.is_empty() {
            let ok = self.child.wait()?.success();
            let got = self.hash.finalize().to_hex();
            let empty = self.bytes.get() == 0;
            if !ok || (!empty && self.want.trim().trim_start_matches("0x") != got.as_str()) {
                return Err(std::io::Error::other("fetch failed or checksum mismatch"));
            }
        }
        Ok(n)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (root, cmd) = (&args[0], &args[3..]);
    let (first, last): (u32, u32) = (args[1].parse().unwrap(), args[2].parse().unwrap());
    let mut sr = StateRoot::default();
    let mut total = 0u64;
    for n in first..=last {
        let dir = format!("{root}/{n}");
        let account = fetch(cmd, &format!("{dir}/account"));
        let account = if account.is_empty() {
            account
        } else {
            let side = fetch(cmd, &format!("{dir}/account.blake3"));
            read_verified_bytes(account, &side).expect("account checksum")
        };
        // size first (fetch of one byte count): an empty stream has no sidecar
        let size = fetch_size(cmd, &format!("{dir}/storage"));
        let passes = u32::try_from(size.div_ceil(PASS_BYTES).clamp(1, 256)).unwrap();
        let want = if size == 0 {
            String::new()
        } else {
            String::from_utf8(fetch(cmd, &format!("{dir}/storage.blake3"))).unwrap()
        };
        let bytes = std::rc::Rc::new(std::cell::Cell::new(0));
        let leaves = shard_leaves_streamed(&account, passes, || {
            bytes.set(0);
            let child = run(cmd, &format!("{dir}/storage"))
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|source| SnapshotError::Io {
                    path: dir.clone().into(),
                    source,
                })?;
            Ok(Checked {
                child,
                hash: blake3::Hasher::new(),
                want: want.clone(),
                bytes: bytes.clone(),
            })
        })
        .expect("shard");
        assert_eq!(bytes.get(), size, "shard {n}: storage length");
        total += size;
        sr.add_shard(&leaves).expect("order");
        eprintln!(
            "shard {n}: {} accounts so far {}, storage {size} bytes in {passes} passes",
            leaves.len(),
            sr.accounts
        );
    }
    println!("accounts {}", sr.accounts);
    println!("storage bytes {total}");
    println!("state root {}", sr.root());
}

/// Size of a file through the same fetch command, with its `cat` swapped for `stat -c %s`.
fn fetch_size(cmd: &[String], path: &str) -> u64 {
    let mut c: Vec<String> = cmd.to_vec();
    assert_eq!(
        c.pop().as_deref(),
        Some("cat"),
        "fetch command must end in cat"
    );
    c.extend(["stat", "-c", "%s"].map(String::from));
    String::from_utf8(fetch(&c, path))
        .unwrap()
        .trim()
        .parse()
        .expect("size")
}
