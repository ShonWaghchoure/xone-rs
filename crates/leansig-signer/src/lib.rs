//! leanSig signer library with a C ABI (`include/leansig_signer.h`): key generation from a 32-byte
//! seed and leaf range, the public key, and a signature at a leaf, for scheme `0x0017` (Poseidon1,
//! the default of every call without a scheme argument) and `0x0018` (WP v0.6 as written,
//! Poseidon2; the `_scheme` calls). It wraps [`xone_evm::pq_leansig::SigningKey`] and
//! [`xone_evm::pq_leansig_p2::SigningKey`] so every caller signs byte-identically. Callers keep their
//! own verifiers and their own leaf logs. `leansig_verify` checks one signature against one public
//! key, so a client whose own verifier is slow can verify through this library. Devnet only;
//! upstream leanSig is unaudited.
#![allow(unsafe_code)] // the C ABI boundary only: null-checked raw pointers to fixed-size buffers

use xone_evm::pq_leansig::{signature_leaf, MESSAGE_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use xone_evm::{pq_leansig as v06, pq_leansig_p2 as p2};

/// Opaque key handle of the C ABI: a key of one scheme.
pub enum LeansigKey {
    /// `0x0017`.
    V06(v06::SigningKey),
    /// `0x0018`.
    P2(p2::SigningKey),
}

impl LeansigKey {
    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::V06(k) => k.public_key(),
            Self::P2(k) => k.public_key(),
        }
    }

    fn sign(&mut self, leaf: u32, msg: &[u8; MESSAGE_LEN]) -> Option<Vec<u8>> {
        match self {
            Self::V06(k) => k.sign(leaf, msg),
            Self::P2(k) => k.sign(leaf, msg),
        }
    }
}

/// The key of `scheme` built from `seed` over `first..=last`, through the cache `path` when given.
fn build(
    scheme: u16,
    seed: [u8; 32],
    (first, last): (u32, u32),
    path: Option<&std::path::Path>,
) -> *mut LeansigKey {
    let key = match (scheme, path) {
        (v06::SCHEME_ID, None) => {
            v06::SigningKey::from_seed(seed, first, last).map(LeansigKey::V06)
        }
        (v06::SCHEME_ID, Some(p)) => {
            v06::SigningKey::open_cached(seed, first, last, p, None).map(LeansigKey::V06)
        }
        (p2::SCHEME_ID, None) => p2::SigningKey::from_seed(seed, first, last).map(LeansigKey::P2),
        (p2::SCHEME_ID, Some(p)) => {
            p2::SigningKey::open_cached(seed, first, last, p, None).map(LeansigKey::P2)
        }
        _ => None,
    };
    key.map_or(std::ptr::null_mut(), |k| Box::into_raw(Box::new(k)))
}

/// The path of a NUL-terminated C string.
///
/// # Safety
/// `path` is a non-null NUL-terminated string.
unsafe fn c_path<'a>(path: *const std::ffi::c_char) -> Option<&'a std::path::Path> {
    // SAFETY: non-null and NUL-terminated, per the contract above.
    let path = unsafe { std::ffi::CStr::from_ptr(path) };
    #[cfg(unix)]
    let p = Some(std::path::Path::new(
        <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(path.to_bytes()),
    ));
    #[cfg(not(unix))]
    let p = path.to_str().ok().map(std::path::Path::new);
    p
}

/// `leansig_key_new`: the key of `seed` over `first_leaf..=last_leaf`, or null.
///
/// # Safety
/// `seed` is null or points to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn leansig_key_new(
    seed: *const [u8; 32],
    first_leaf: u32,
    last_leaf: u32,
) -> *mut LeansigKey {
    // SAFETY: the caller passes null or 32 readable bytes.
    // SAFETY: the same contract as the call it forwards to.
    unsafe { leansig_key_new_scheme(v06::SCHEME_ID, seed, first_leaf, last_leaf) }
}

/// `leansig_key_new_scheme`: [`leansig_key_new`] for `scheme_id` (`0x0017` or `0x0018`); null for
/// any other id.
///
/// # Safety
/// `seed` is null or points to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn leansig_key_new_scheme(
    scheme_id: u16,
    seed: *const [u8; 32],
    first_leaf: u32,
    last_leaf: u32,
) -> *mut LeansigKey {
    // SAFETY: the caller passes null or 32 readable bytes.
    match unsafe { seed.as_ref() } {
        Some(seed) => build(scheme_id, *seed, (first_leaf, last_leaf), None),
        None => std::ptr::null_mut(),
    }
}

/// `leansig_key_new_cached`: [`leansig_key_new`] through the encrypted cache file `path` (
/// NUL-terminated; by convention `<leanSig key file>.tree`): the cached key when the file
/// authenticates under the seed and matches the range, else a fresh build that is written there.
/// The key rewrites the file each time its prepared window moves forward. Null on a null argument
/// or an empty range.
///
/// # Safety
/// `seed` is null or points to 32 readable bytes; `path` is null or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn leansig_key_new_cached(
    seed: *const [u8; 32],
    first_leaf: u32,
    last_leaf: u32,
    path: *const std::ffi::c_char,
) -> *mut LeansigKey {
    // SAFETY: the same contract as the call it forwards to.
    unsafe { leansig_key_new_cached_scheme(v06::SCHEME_ID, seed, first_leaf, last_leaf, path) }
}

/// `leansig_key_new_cached_scheme`: [`leansig_key_new_cached`] for `scheme_id` (`0x0017` or
/// `0x0018`; each scheme seals its cache under its own label); null for any other id.
///
/// # Safety
/// `seed` is null or points to 32 readable bytes; `path` is null or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn leansig_key_new_cached_scheme(
    scheme_id: u16,
    seed: *const [u8; 32],
    first_leaf: u32,
    last_leaf: u32,
    path: *const std::ffi::c_char,
) -> *mut LeansigKey {
    // SAFETY: the caller passes null or 32 readable bytes, and null or a C string.
    let (Some(seed), false) = (unsafe { seed.as_ref() }, path.is_null()) else {
        return std::ptr::null_mut();
    };
    // SAFETY: non-null and NUL-terminated, per the contract above.
    match unsafe { c_path(path) } {
        Some(p) => build(scheme_id, *seed, (first_leaf, last_leaf), Some(p)),
        None => std::ptr::null_mut(),
    }
}

/// `leansig_key_free`.
///
/// # Safety
/// `key` is null or a handle from [`leansig_key_new`] not freed before.
#[no_mangle]
pub unsafe extern "C" fn leansig_key_free(key: *mut LeansigKey) {
    if !key.is_null() {
        // SAFETY: a live handle of leansig_key_new, freed once.
        drop(unsafe { Box::from_raw(key) });
    }
}

/// `leansig_public_key`: 0, or -1 on a null argument.
///
/// # Safety
/// `key` is null or a live handle; `out` is null or points to 52 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn leansig_public_key(
    key: *const LeansigKey,
    out: *mut [u8; PUBLIC_KEY_LEN],
) -> i32 {
    // SAFETY: null or valid, per the contract above.
    let (Some(key), Some(out)) = (unsafe { key.as_ref() }, unsafe { out.as_mut() }) else {
        return -1;
    };
    out.copy_from_slice(&key.public_key());
    0
}

/// `leansig_sign`: 0, -1 on a null argument, -2 when the key refuses the leaf.
///
/// # Safety
/// `key` is null or a live handle used by one thread at a time; `msg` is null or 32 readable
/// bytes; `out` is null or 2,540 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn leansig_sign(
    key: *mut LeansigKey,
    leaf: u32,
    msg: *const [u8; MESSAGE_LEN],
    out: *mut [u8; SIGNATURE_LEN],
) -> i32 {
    // SAFETY: null or valid, per the contract above.
    let (Some(key), Some(msg), Some(out)) =
        (unsafe { key.as_mut() }, unsafe { msg.as_ref() }, unsafe {
            out.as_mut()
        })
    else {
        return -1;
    };
    match key.sign(leaf, msg) {
        Some(sig) if sig.len() == SIGNATURE_LEN => {
            out.copy_from_slice(&sig);
            0
        }
        _ => -2,
    }
}

/// `leansig_verify`: 1 when `sig` is a valid signature of `msg` under `pk` at exactly `leaf` (the
/// leaf its first four bytes name), 0 when it is not, -1 on a null argument.
///
/// # Safety
/// `pk` is null or 52 readable bytes; `msg` is null or 32 readable bytes; `sig` is null or 2,540
/// readable bytes.
#[no_mangle]
pub unsafe extern "C" fn leansig_verify(
    pk: *const [u8; PUBLIC_KEY_LEN],
    leaf: u32,
    msg: *const [u8; MESSAGE_LEN],
    sig: *const [u8; SIGNATURE_LEN],
) -> i32 {
    // SAFETY: null or valid, per the contract above.
    let (Some(pk), Some(msg), Some(sig)) =
        (unsafe { pk.as_ref() }, unsafe { msg.as_ref() }, unsafe {
            sig.as_ref()
        })
    else {
        return -1;
    };
    // SAFETY: the same contract as the call it forwards to.
    unsafe { leansig_verify_scheme(v06::SCHEME_ID, pk, leaf, msg, sig) }
}

/// `leansig_verify_scheme`: [`leansig_verify`] for `scheme_id`; 0 for an unknown id.
///
/// # Safety
/// As [`leansig_verify`].
#[no_mangle]
pub unsafe extern "C" fn leansig_verify_scheme(
    scheme_id: u16,
    pk: *const [u8; PUBLIC_KEY_LEN],
    leaf: u32,
    msg: *const [u8; MESSAGE_LEN],
    sig: *const [u8; SIGNATURE_LEN],
) -> i32 {
    // SAFETY: null or valid, per the contract above.
    let (Some(pk), Some(msg), Some(sig)) =
        (unsafe { pk.as_ref() }, unsafe { msg.as_ref() }, unsafe {
            sig.as_ref()
        })
    else {
        return -1;
    };
    let ok = signature_leaf(sig) == Some(leaf)
        && match scheme_id {
            v06::SCHEME_ID => v06::verify(pk, msg, sig),
            p2::SCHEME_ID => p2::verify(pk, msg, sig),
            _ => false,
        };
    i32::from(ok)
}

/// `leansig_consensus_leaf`: the consensus leaf of `(round, msg_type)` for activation round
/// `activation_round` under `scheme_id`'s rule (`0x0017`: `1 + 4 x (round - r0) + type`;
/// `0x0018`: `(round - r0) x 3 + type`, leaf 0 excluded), written to `out`. 0 on success, -1 on a
/// null `out`, -2 when the round, type or id has no leaf.
///
/// # Safety
/// `out` is null or points to a writable `u32`.
#[no_mangle]
pub unsafe extern "C" fn leansig_consensus_leaf(
    scheme_id: u16,
    round: u64,
    activation_round: u64,
    msg_type: u8,
    out: *mut u32,
) -> i32 {
    // SAFETY: null or valid, per the contract above.
    let Some(out) = (unsafe { out.as_mut() }) else {
        return -1;
    };
    let leaf = match scheme_id {
        v06::SCHEME_ID => v06::consensus_leaf(round, activation_round, msg_type),
        p2::SCHEME_ID => p2::consensus_leaf(round, activation_round, msg_type),
        _ => None,
    };
    match leaf {
        Some(l) => {
            *out = l;
            0
        }
        None => -2,
    }
}
