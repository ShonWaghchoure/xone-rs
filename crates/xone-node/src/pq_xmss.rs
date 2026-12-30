//! The keystore of a leanXMSS-160 candidate key (lab builds only, `pq-profiles-lab`): `xone pq keygen
//! --scheme xmss` writes it, and `register-candidate` and the leaf log commands open it.

use std::path::{Path, PathBuf};

use alloy_primitives::B256;
use xone_consensus::v2::pq_registry_a1 as a1;
use xone_signer::keystore_dir::Kdf;
use xone_signer::local_keystore::read_password_file;

/// The keystore id of leanXMSS-160.
const LEAN_XMSS_160_ID: u16 = xone_primitives::pq_scheme::LEAN_XMSS_160.id;

fn os_random<const N: usize>() -> Result<[u8; N], String> {
    use std::io::Read as _;
    let mut b = [0u8; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("no system randomness: {e}"))?;
    Ok(b)
}

fn xmss_output_paths(out: &str) -> (PathBuf, PathBuf) {
    let p = PathBuf::from(out);
    if p.extension().and_then(|e| e.to_str()) == Some("json") {
        let cache = p.with_extension("cache");
        (p, cache)
    } else {
        (
            PathBuf::from(format!("{out}.json")),
            PathBuf::from(format!("{out}.cache")),
        )
    }
}

/// The files of a new key and its public facts.
pub struct XmssKeygenOutput {
    pub keystore_path: PathBuf,
    pub cache_path: PathBuf,
    pub leaf_range: [u32; 2],
    pub public_key: Vec<u8>,
    pub key_hash: B256,
}

/// Writes a new leanXMSS-160 key over leaves `[0, leaves - 1]` to `<out>.json` and `<out>.cache` (0600).
/// Existing files are refused.
pub fn generate_xmss_keystore(
    out: &str,
    password_file: &Path,
    first_leaf: u64,
    leaves: u64,
    threads: usize,
    light: bool,
) -> Result<XmssKeygenOutput, String> {
    use xone_pq_profile::keys::{LeanKey160, PqSigningKey};
    use xone_signer::pq_keystore::{
        decrypt_checked, encrypt_stateful, CachedLeanPairCheck, StatefulMeta,
        EIP_8310_STATEFUL_SPEC,
    };

    if first_leaf != 0 {
        return Err(format!(
            "--first-leaf {first_leaf}: must be 0 so leaf 0 is available for Proof of Possession"
        ));
    }
    if leaves < 2 {
        return Err(format!(
            "--leaves {leaves}: must be at least 2 (leaf 0 for PoP, leaves 1.. for signing)"
        ));
    }
    let last_u64 = first_leaf
        .checked_add(leaves - 1)
        .filter(|&v| v <= u64::from(u32::MAX))
        .ok_or("--leaves: leaf range exceeds u32::MAX")?;
    let first = u32::try_from(first_leaf).map_err(|_| "--first-leaf out of u32 range")?;
    let last = u32::try_from(last_u64).map_err(|_| "--leaves out of u32 range")?;
    if !(1..=256).contains(&threads) {
        return Err("--threads: must be between 1 and 256".into());
    }

    let (key_path, cache_path) = xmss_output_paths(out);
    for p in [&key_path, &cache_path] {
        if p.symlink_metadata().is_ok() {
            return Err(format!("--out {}: the file is already there", p.display()));
        }
    }

    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    let seed = os_random::<32>()?;
    let key = if threads > 1 {
        LeanKey160::pruned_parallel(&seed, first, last, threads, None, &mut |_| true)
            .map_err(|e| format!("XMSS keygen failed: {e:?}"))?
    } else {
        LeanKey160::pruned(&seed, first, last).ok_or("empty XMSS leaf range")?
    };
    let pk = key.public_key();
    let cache = key.cache();
    let kh = a1::key_hash(LEAN_XMSS_160_ID, &pk);

    let mut secret = [0u8; 40];
    secret[..32].copy_from_slice(&seed);
    secret[32..36].copy_from_slice(&first.to_be_bytes());
    secret[36..40].copy_from_slice(&last.to_be_bytes());

    let meta = StatefulMeta {
        spec: EIP_8310_STATEFUL_SPEC.to_string(),
        leaf_range: [first, last],
        pop_leaf: 0,
        key_hash: format!("{kh:#x}"),
    };
    let kdf = if light { Kdf::Light } else { Kdf::Standard };
    let json_text = encrypt_stateful(LEAN_XMSS_160_ID, &secret, &pk, &pw, kdf, &meta)
        .map_err(|e| format!("encrypt keystore: {e}"))?;

    // Verify the encrypted file decrypts cleanly and matches the cache before touching disk.
    let check = CachedLeanPairCheck {
        public_key: &pk,
        cache: &cache,
    };
    decrypt_checked(json_text.as_bytes(), &pw, &check)
        .map_err(|e| format!("self-check failed: {e}"))?;

    crate::keystore::write_new_bytes(&[
        (key_path.clone(), json_text.into_bytes()),
        (cache_path.clone(), cache),
    ])?;

    Ok(XmssKeygenOutput {
        keystore_path: key_path,
        cache_path,
        leaf_range: [first, last],
        public_key: pk,
        key_hash: kh,
    })
}

/// Opens a key file of [`generate_xmss_keystore`], from its tree cache when that is beside it.
pub fn open_xmss_key(
    key_path: &Path,
    password_file: &Path,
) -> Result<xone_pq_profile::keys::LeanKey160, String> {
    use xone_pq_profile::keys::LeanKey160;
    use xone_signer::pq_keystore::{
        decrypt_checked, stored_public_key, CachedLeanPairCheck, ProfilePairCheck,
    };

    let pw = read_password_file(password_file).map_err(|e| format!("--password: {e}"))?;
    let json = xone_signer::read_secret_file(key_path, 64 * 1024)
        .map_err(|e| format!("{}: {e}", key_path.display()))?;
    let cache_path = key_path.with_extension("cache");
    let (s, cache_bytes) = if cache_path.is_file() {
        let cache =
            std::fs::read(&cache_path).map_err(|e| format!("{}: {e}", cache_path.display()))?;
        let label = stored_public_key(&json).map_err(|e| format!("{}: {e}", key_path.display()))?;
        let check = CachedLeanPairCheck {
            public_key: &label,
            cache: &cache,
        };
        let s = decrypt_checked(&json, &pw, &check)
            .map_err(|e| format!("{}: {e}", key_path.display()))?;
        (s, Some(cache))
    } else {
        let s = decrypt_checked(&json, &pw, &ProfilePairCheck)
            .map_err(|e| format!("{}: {e}", key_path.display()))?;
        (s, None)
    };
    if s.algorithm != LEAN_XMSS_160_ID {
        return Err(format!(
            "{}: expected leanXMSS-160 scheme {:#06x}, got {:#06x}",
            key_path.display(),
            LEAN_XMSS_160_ID,
            s.algorithm
        ));
    }
    let seed: [u8; 32] = s
        .secret
        .get(..32)
        .and_then(|b| b.try_into().ok())
        .ok_or("XMSS secret seed length")?;
    let lo = u32::from_be_bytes(
        s.secret
            .get(32..36)
            .and_then(|b| b.try_into().ok())
            .ok_or("XMSS first leaf")?,
    );
    let hi = u32::from_be_bytes(
        s.secret
            .get(36..40)
            .and_then(|b| b.try_into().ok())
            .ok_or("XMSS last leaf")?,
    );
    match cache_bytes {
        Some(cache) => LeanKey160::from_cache(&seed, &s.public_key, &cache)
            .ok_or_else(|| format!("{}: cache does not match keystore", cache_path.display())),
        None => LeanKey160::pruned(&seed, lo, hi).ok_or_else(|| "empty XMSS leaf range".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// The file carries the EIP-8310 leaf range, and the key opens with and without its tree cache.
    #[test]
    fn a_new_key_records_its_leaf_range_and_opens() {
        use xone_pq_profile::keys::PqSigningKey as _;
        use xone_signer::pq_keystore::{stored_stateful_meta, EIP_8310_STATEFUL_SPEC};
        let dir = tempfile::tempdir().unwrap();
        let pw = dir.path().join("pw");
        std::fs::write(&pw, "test-password\n").unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        let prefix = dir.path().join("k");
        let out = generate_xmss_keystore(prefix.to_str().unwrap(), &pw, 0, 64, 1, true).unwrap();
        let raw = std::fs::read(&out.keystore_path).unwrap();
        let meta = stored_stateful_meta(&raw).unwrap().unwrap();
        assert_eq!(meta.spec, EIP_8310_STATEFUL_SPEC);
        assert_eq!((meta.leaf_range, meta.pop_leaf), ([0, 63], 0));
        let open = || open_xmss_key(&out.keystore_path, &pw).unwrap().public_key();
        assert_eq!(open(), out.public_key);
        std::fs::remove_file(&out.cache_path).unwrap();
        assert_eq!(open(), out.public_key);
    }
}
