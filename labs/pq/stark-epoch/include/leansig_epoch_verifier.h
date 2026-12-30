/* v1 STARK epoch proof verifier for leanSig 0x0017 (WP v0.6 epoch attestation). Devnet only; the
 * aggregator (leanMultisig e2592df4) is unaudited upstream. Link libpq_lab_stark_epoch (cdylib or staticlib,
 * built with --features pq-devnet). Thread-safe; the first call sets up the verifier. */
#ifndef LEANSIG_EPOCH_VERIFIER_H
#define LEANSIG_EPOCH_VERIFIER_H
#include <stddef.h>
#include <stdint.h>

#define LEANSIG_EPOCH_OK 0
#define LEANSIG_EPOCH_BAD_INPUT (-1) /* null pointer, 0 or >108 keys, bad or repeated key */
#define LEANSIG_EPOCH_REJECTED (-2)  /* proof does not decode, is over 512 KiB, or does not verify */
#define LEANSIG_EPOCH_KEY_LEN 52

/* proof: the epoch proof bytes. message: 32 bytes, the v0.6 epoch attestation digest the caller
 * computed from its own chain. leaf: the attestation leaf. keys: n_keys x 52-byte leanSig public keys
 * of the signers, any order. */
int32_t leansig_epoch_attestation_verify(const uint8_t *proof, size_t proof_len, const uint8_t *message,
                                         uint32_t leaf, const uint8_t *keys, size_t n_keys);

#endif
