//! C ABI of the v1 verifier (`include/leansig_epoch_verifier.h`): one call that every client links.
//! No allocation crosses the boundary and no panic leaves it.
use crate::{Expected, setup_verifier, verify_attestation};
use leansig_wrapper::xmss_public_key_from_ssz;
use std::sync::Once;

/// The proof verifies for exactly this message, leaf and key set.
pub const LEANSIG_EPOCH_OK: i32 = 0;
/// A null pointer, a key count of 0 or above 108, a key that does not decode, or a key given twice.
pub const LEANSIG_EPOCH_BAD_INPUT: i32 = -1;
/// The proof does not decode, is over 512 KiB, or does not verify.
pub const LEANSIG_EPOCH_REJECTED: i32 = -2;
/// leanSig public key bytes (SSZ: root 8 x u32 LE, parameter 5 x u32 LE).
pub const KEY_LEN: usize = 52;
const MAX_KEYS: usize = 108;

static INIT: Once = Once::new();

/// Verifies a v1 epoch proof: `proof` aggregates leanSig `0x0017` signatures of every key in `keys`
/// (`n_keys` x 52 bytes, any order) over the 32-byte `message` at `leaf`.
///
/// # Safety
/// `proof` must point to `proof_len` readable bytes, `message` to 32, `keys` to `n_keys * 52`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leansig_epoch_attestation_verify(
    proof: *const u8,
    proof_len: usize,
    message: *const u8,
    leaf: u32,
    keys: *const u8,
    n_keys: usize,
) -> i32 {
    if proof.is_null() || message.is_null() || keys.is_null() || !(1..=MAX_KEYS).contains(&n_keys) {
        return LEANSIG_EPOCH_BAD_INPUT;
    }
    // SAFETY: the caller guarantees the lengths (see above); n_keys <= 108 bounds the multiply.
    let (proof, message, keys) = unsafe {
        (
            std::slice::from_raw_parts(proof, proof_len),
            std::slice::from_raw_parts(message, 32),
            std::slice::from_raw_parts(keys, n_keys * KEY_LEN),
        )
    };
    std::panic::catch_unwind(|| verify(proof, message, leaf, keys))
        .unwrap_or(LEANSIG_EPOCH_REJECTED)
}

/// The safe body of [`leansig_epoch_attestation_verify`].
pub fn verify(proof: &[u8], message: &[u8], leaf: u32, keys: &[u8]) -> i32 {
    let Ok(message) = <[u8; 32]>::try_from(message) else {
        return LEANSIG_EPOCH_BAD_INPUT;
    };
    let Ok(mut keys) = keys
        .chunks(KEY_LEN)
        .map(|k| {
            if k.len() == KEY_LEN {
                xmss_public_key_from_ssz(k)
            } else {
                Err(())
            }
        })
        .collect::<Result<Vec<_>, ()>>()
    else {
        return LEANSIG_EPOCH_BAD_INPUT;
    };
    keys.sort();
    if keys.is_empty() || keys.len() > MAX_KEYS || keys.windows(2).any(|w| w[0] == w[1]) {
        return LEANSIG_EPOCH_BAD_INPUT;
    }
    INIT.call_once(setup_verifier);
    match verify_attestation(
        &Expected {
            message,
            slot: leaf,
            keys,
        },
        proof,
    ) {
        Ok(()) => LEANSIG_EPOCH_OK,
        Err(_) => LEANSIG_EPOCH_REJECTED,
    }
}
