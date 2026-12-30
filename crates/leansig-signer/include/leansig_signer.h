/* leanSig signer and verifier library. Devnet only; upstream leanSig is unaudited. Two schemes:
 *   0x0017  SIGAbortingTargetSumLifetime32Dim46Base8 at leanSig c08a3bae, Poseidon1 over KoalaBear.
 *           Every call without a scheme argument is 0x0017, as before.
 *   0x0018  The WP v0.6 parameters as written: the same instance (leanSig a7bf5a31) over Poseidon2
 *           KoalaBear, built from leanSig f4773484. Use the *_scheme calls. No 0x0017 signature
 *           verifies as 0x0018 and no 0x0018 one as 0x0017.
 *
 * Wire (both): public key 52 bytes (SSZ); signature 2,540 bytes = leaf (u32 little endian) || SSZ;
 * message 32 bytes. A key is rebuilt from a 32-byte seed (ChaCha20) and its first and last leaf; the
 * same seed, scheme and range always give the same key and, for the same leaf and message, the same
 * signature bytes. Vectors of 0x0018: spec/pq/vectors/leansig_p2_v06.json.
 *
 * Leaf rule of the consensus messages (the caller computes it, or calls leansig_consensus_leaf, and
 * keeps a leaf log); type: seal 0, vote 1, timeout 2:
 *   0x0017: leaf = 1 + 4 * (round - activation_round) + type; type 3 is the epoch attestation.
 *   0x0018: leaf = (round - activation_round) * 3 + type, except leaf 0 (the seal of the activation
 *           round has no leaf).
 * Leaf 0 is the proof of possession of both. A leaf must never sign two different messages. Signing
 * only moves forward: a leaf below the key's prepared window is refused.
 *
 * A handle is not thread safe: serialize calls on one handle. */
#ifndef LEANSIG_SIGNER_H
#define LEANSIG_SIGNER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LEANSIG_SCHEME_ID 0x0017
#define LEANSIG_P2_SCHEME_ID 0x0018
#define LEANSIG_PUBLIC_KEY_LEN 52
#define LEANSIG_SIGNATURE_LEN 2540
#define LEANSIG_MESSAGE_LEN 32

typedef struct leansig_key leansig_key;

/* Builds the key of `seed` over leaves first_leaf..=last_leaf. NULL for an empty range or a null
 * seed. Slow: hashes at least 2^17 one-time keys. Free with leansig_key_free. */
leansig_key *leansig_key_new(const uint8_t seed[32], uint32_t first_leaf, uint32_t last_leaf);

/* leansig_key_new through an encrypted cache file `path` (NUL-terminated; by convention
 * "<leanSig key file>.tree"). Loads the built key from it in seconds when the file authenticates
 * (ChaCha20-Poly1305 under HKDF-SHA256 of the seed, bound to the public key and the range);
 * otherwise builds the key and writes the file (0600, temp + fsync + rename). The key rewrites the
 * file each time its prepared window moves forward. The cache holds no leaf state: the caller's
 * leaf log still decides which leaves may sign. NULL on a null argument or an empty range. */
leansig_key *leansig_key_new_cached(const uint8_t seed[32], uint32_t first_leaf,
                                    uint32_t last_leaf, const char *path);

/* leansig_key_new / leansig_key_new_cached for scheme_id 0x0017 or 0x0018 (each scheme seals its
 * cache under its own label). NULL for any other id, a null argument or an empty range. */
leansig_key *leansig_key_new_scheme(uint16_t scheme_id, const uint8_t seed[32],
                                    uint32_t first_leaf, uint32_t last_leaf);
leansig_key *leansig_key_new_cached_scheme(uint16_t scheme_id, const uint8_t seed[32],
                                           uint32_t first_leaf, uint32_t last_leaf,
                                           const char *path);

/* Frees a key; NULL is ignored. */
void leansig_key_free(leansig_key *key);

/* Writes the 52-byte public key. 0 on success, -1 on a null argument. */
int32_t leansig_public_key(const leansig_key *key, uint8_t out[LEANSIG_PUBLIC_KEY_LEN]);

/* Signs the 32-byte `msg` at `leaf`, writing 2,540 bytes. 0 on success, -1 on a null argument,
 * -2 when the leaf is outside the key's range or below its prepared window, or the encoding
 * aborted. */
int32_t leansig_sign(leansig_key *key, uint32_t leaf, const uint8_t msg[LEANSIG_MESSAGE_LEN],
                     uint8_t out[LEANSIG_SIGNATURE_LEN]);

/* Verifies `sig` over the 32-byte `msg` under the 52-byte `pk` at exactly `leaf` (the leaf the
 * signature's first four bytes name). 1 valid, 0 invalid, -1 on a null argument. Thread safe. */
int32_t leansig_verify(const uint8_t pk[LEANSIG_PUBLIC_KEY_LEN], uint32_t leaf,
                       const uint8_t msg[LEANSIG_MESSAGE_LEN],
                       const uint8_t sig[LEANSIG_SIGNATURE_LEN]);

/* leansig_verify for scheme_id. 1 valid, 0 invalid or an unknown id, -1 on a null argument. */
int32_t leansig_verify_scheme(uint16_t scheme_id, const uint8_t pk[LEANSIG_PUBLIC_KEY_LEN],
                              uint32_t leaf, const uint8_t msg[LEANSIG_MESSAGE_LEN],
                              const uint8_t sig[LEANSIG_SIGNATURE_LEN]);

/* The consensus leaf of (round, msg_type) for activation_round under scheme_id's rule, into *out.
 * 0 on success, -1 on a null out, -2 when there is no leaf (before activation, another type, past
 * 2^32 - 1, leaf 0 of 0x0018, or an unknown id). */
int32_t leansig_consensus_leaf(uint16_t scheme_id, uint64_t round, uint64_t activation_round,
                               uint8_t msg_type, uint32_t *out);

#ifdef __cplusplus
}
#endif

#endif
