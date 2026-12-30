#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The leanSig self-rotation signs at the last leaf of the current key's range, which moves
//! the key's prepared window to its last bottom tree. The window only moves forward, so the
//! signature is made on a scratch copy of the key cache and the cache of the running node stays.

use std::os::unix::fs::PermissionsExt as _;
use xone_consensus::v2::hybrid::LeanSigKey;
use xone_node::keystore::{leansig_self_rotation_keys, new_leansig_key_file};

#[test]
fn the_rotation_signature_leaves_the_live_key_cache_where_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let pwfile = dir.path().join("pw");
    std::fs::write(&pwfile, "pw\n").unwrap();
    std::fs::set_permissions(&pwfile, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pw = xone_signer::local_keystore::read_password_file(&pwfile).unwrap();

    // the current key: three bottom trees, so its last leaf is outside the first prepared window
    let prefix = dir.path().join("seat");
    let cur = dir.path().join("seat-leansig.json");
    let last = 2 * 65_536 + 4_000;
    new_leansig_key_file(&cur, &pw, (0, last), true).unwrap();
    let live = LeanSigKey::cache_path(&cur);
    let before = std::fs::read(&live).expect("the key cache is written with the key");
    assert_eq!(LeanSigKey::open(&cur, &pw).unwrap().rotation_leaf(), last);

    // the next key: made with its cache beside it, never over the current file
    let next = dir.path().join("seat-leansig-next.json");
    let prefix = prefix.to_str().unwrap();
    assert!(leansig_self_rotation_keys(prefix, &cur, &pwfile, (0, 4_000), true).is_err());
    let (mut old, mut new) =
        leansig_self_rotation_keys(prefix, &next, &pwfile, (0, 4_000), true).unwrap();
    assert!(LeanSigKey::cache_path(&next).is_file());
    let digest = alloy_primitives::B256::repeat_byte(0x77);
    let sig = old.key.sign_rotation(&digest).unwrap();
    assert!(xone_evm::pq_leansig::verify(
        old.key.public_key(),
        digest.as_slice(),
        &sig
    ));
    assert_eq!(xone_evm::pq_leansig::signature_leaf(&sig), Some(last));
    assert!(new.sign_pop(&digest).is_ok());
    drop(old);

    // the live cache is byte for byte what it was, the scratch copy is gone, and the key still
    // signs its first leaves (a moved window would refuse them)
    assert_eq!(std::fs::read(&live).unwrap(), before);
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.contains("scratch"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    let mut live_key = LeanSigKey::open(&cur, &pw).unwrap();
    assert!(live_key.sign_pop(&digest).is_ok());
}

/// The next key file comes while the node runs: the watcher hands the key over once, after
/// the file is there, and never before.
#[test]
fn the_next_key_file_is_loaded_while_the_node_runs() {
    use xone_node::services::producer::NextLeanSigWatch;
    let dir = tempfile::tempdir().unwrap();
    let pwfile = dir.path().join("pw");
    std::fs::write(&pwfile, "pw\n").unwrap();
    std::fs::set_permissions(&pwfile, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pw = xone_signer::local_keystore::read_password_file(&pwfile).unwrap();
    let file = dir.path().join("seat-leansig-next.json");
    let w = NextLeanSigWatch::new(file.clone(), pwfile);
    assert!(w.take().is_none(), "no file, no key");
    let made = new_leansig_key_file(&file, &pw, (0, 4_000), true).unwrap();
    let start = std::time::Instant::now();
    let key = loop {
        if let Some(k) = w.take() {
            break k;
        }
        assert!(start.elapsed().as_secs() < 90, "the key was not loaded");
        std::thread::sleep(std::time::Duration::from_millis(500));
    };
    assert_eq!(key.public_key(), made.public_key());
    assert!(w.take().is_none(), "handed over once");
}
