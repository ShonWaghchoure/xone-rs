# Chain 5150 against white paper v0.6: every difference

This page is the one record of where chain 5150 differs from white paper (WP) v0.6, why, and whether the difference ends at a later fork or is a paper correction. Nothing here changes consensus. Status words: **decided** (owner decision recorded), **proposed** (a recommendation, not yet approved), **open** (no decision). The owner decided rows 1 to 3 and 6 on 26 Dec 2026. Evidence words: **verified** (read in the code or a test at the path given), **unverified** (taken from a record, not re-checked in this repository).

Chain 5150 is a fast devnet. It passed through the v0.5 stages and then took the two v0.6 rows on 26 Dec 2026 (see [`v06-activation-record.md`](v06-activation-record.md)). Consensus seals and votes on 5150 are still signed with ML-DSA-65 (`0x0002`); leanSig `0x0017` is live in the `0x0101` precompile and in `PQRegistry` only. A planned later fork row switches consensus signatures to `0x0017`. Because of that, the rules below that concern consensus messages (leaf rule, domain tag) are verified in code and test vectors but are not yet exercised by 5150 blocks.

## Summary table

| # | Item | WP v0.6 | Chain 5150 / xOneRS | Status | Changes at a later fork? |
|---|---|---|---|---|---|
| 1 | Hash | Poseidon2 over KoalaBear | Poseidon1 over KoalaBear, leanSig `c08a3bae` | decided 24 Dec 2026; kept on later 5150 forks 26 Dec 2026 | No. Correct the paper. |
| 2 | Leaf rule | `(round - activationRound) * 3 + msgType` | `1 + (round - activationRound) * 4 + msgType` (stride 4, slot 3 = epoch attestation); leaf 0 reserved | `+1` decided 26 Dec 2026; stride 4 follows the code and `spec/pq/vectors/leaf_rule_v06.tsv` (activation rule 2, 27 Dec 2026) | No. Correct the paper. |
| 3 | Domain tag | No chain ID | Chain ID bound | decided (pinned in code; kept on later 5150 forks, 26 Dec 2026) | No. Correct the paper. |
| 4 | Epoch proofs | Recursive STARK | Option B quorum attestations; no STARK backend ships | interim | Yes, when a STARK backend ships. |
| 5 | History | Not specific to 5150 | v0.5 stages, then v0.6 rows | fact of the chain | No. Re-genesis only. |
| 6 | Epoch length | 900 blocks | 90 blocks | decided 26 Dec 2026: permanent on 5150 (default profile stays 900) | No. |

## 1. Hash: Poseidon1, not Poseidon2

- **Paper:** Sections 2.3 and Appendix B name Poseidon2 over KoalaBear.
- **Implemented:** Poseidon1 over KoalaBear (widths 16 and 24, SHAKE PRF for secret derivation), leanSig revision `c08a3bae`, instance `SIGAbortingTargetSumLifetime32Dim46Base8`. Scheme id `0x0017`.
  - Pin: `crates/xone-evm/Cargo.toml` (`leansig`, `rev = "c08a3bae..."`, verified).
  - Verifier: `crates/xone-evm/src/pq_leansig.rs` (module comment names Poseidon1; verified).
  - Upstream vectors: `crates/xone-evm/tests/vectors/leansig_0017.json`, test `crates/xone-evm/tests/pq_leansig_0017.rs` (verified present).
  - Registry row: [`algorithm-ids.md`](algorithm-ids.md), last section.
- **Reason:** upstream leanSig provides this parameter set only over Poseidon1. It replaced Poseidon2 with Poseidon1 on 17 Mar 2026, before this instance first appeared, so a Poseidon2 build would match no upstream implementation or vector (claim from `algorithm-ids.md`; the upstream history is **unverified** here). The owner chose Poseidon1 on 24 Dec 2026 (decided; tracked in the scheme-parameters issue and the five-phase leanSig plan, both listed in the repository tracker).
- **Future:** a Poseidon2 scheme would need its own new scheme id and its own vectors, because ids are frozen once used on the wire. None is planned.
- **Paper:** correction approved 26 Dec 2026: replace "Poseidon2" with "Poseidon1" in Sections 2.3 and Appendix B. The owner approves paper edits.

## 2. Leaf 0 is reserved for proof of possession

- **Paper:** Section 5.5: `leaf = (round - activationRound) * 3 + msgType`, with `0 = seal, 1 = vote, 2 = timeout`.
- **Implemented:** `leaf = 1 + (round - activationRound) * 4 + msgType`, same slot order, plus slot `3 = epoch attestation`. Leaf 0 is for proof of possession only. The stride is 4 so that the epoch-attestation leaf of a round does not land on the next round's seal leaf.
  - `crates/xone-pq-profile/src/v06.rs`: `V06LeafRule::with_pop_leaf_zero` (the only constructor), `check_consensus_leaf` (rejects leaf 0), constants `V06_POP_LEAF = 0`, `V06_CONSENSUS_LEAF_OFFSET = 1` and `V06_LEAVES_PER_ROUND = 4` (verified).
  - `crates/xone-evm/src/pq_leansig.rs`: the leaf function for a `0x0017` key, same formula (verified by reading).
  - `crates/xone-consensus/contracts/PQRegistry.sol`: `_checkPopLeaf` accepts a proof of possession only at leaf 0 (verified: called for candidate, rotation and onboarding proofs).
  - Vectors: `spec/pq/vectors/leaf_rule_v06.tsv`.
- **Reason:** Section 6.2 puts proof of possession on a leaf outside the consensus range. With the literal formula, `(activationRound, seal)` also maps to leaf 0, so a one-time leaf would sign two messages. Reuse of a one-time key leaf breaks the scheme.
- **Future:** no change. A key already registered at leaf 0 would break if the rule moved.
- **Paper:** correction approved 26 Dec 2026: add `1 +` to the formula in Section 5.5, or state that leaf 0 is reserved.
- **Not the same as v0.5 code:** the older v0.5 profile (`crates/xone-pq-profile/src/msg.rs`) uses slot order vote 0, timeout 1, seal 2 with the same `+1`. The v0.6 module uses the paper slot order. See [`pq-v06-params.md`](../../spec/consensus/pq-v06-params.md) section 1.

## 3. Domain tag binds the chain ID

- **Paper:** Appendix B: `"XDPoS-PQ-consensus/v1" || msgType || hash`.
- **Implemented:** `"XDPoS-PQ-consensus/v1" || chain_id_be8 || msgType || hash_32`, hashed with Keccak-256 to the 32-byte leanSig message.
  - `crates/xone-pq-profile/src/v06.rs`: `domain_preimage_with_chain_id` (canonical) and `domain_preimage_literal` (comparison only) (verified).
  - `crates/xone-evm/src/pq_leansig.rs`: `consensus_message(chain_id, msg_type, hash)` (verified).
  - Registry signatures use per-site tags bound to `block.chainid`; table in [`pq-v06-normative-alignment.md`](../../spec/consensus/pq-v06-normative-alignment.md) section 2.
- **Reason:** without the chain ID, a signature made on one chain verifies on another that holds the same key. Binding it blocks that replay across mainnet, Apothem and the devnets.
- **Future:** no change.
- **Paper:** correction approved 26 Dec 2026: add the 8-byte big-endian chain ID to the Appendix B tag.
- **Note:** a call site of `consensus_message` in consensus code does not exist yet; only tests call it, because consensus signing on 5150 is still `0x0002`. The switch fork will add the call (**unverified until that fork lands**).

## 4. Epoch proofs: Option B attestations, not recursive STARK

- **Paper:** Section 5.3 and 5.8: recursive STARK proof of each epoch.
- **Implemented:** Option B quorum attestations. The built-in prover has `prover_scheme_id` `0x0102`; `--pq.epoch-prover.backend` is `option-b` by default; `external` is a slot for a STARK backend and is refused at start if none is registered. No STARK backend ships.
  - `crates/xone-node/src/services/pq_epoch_prover.rs`: `EpochProverBackendKind`, `builtin_option_b_backends` (verified).
  - `crates/xone-net/src/pq_epoch_proof.rs`: wire RLP, 7 items in v0.6 (see alignment note section 5).
  - [`pq-epoch-prover-hook.md`](../../spec/consensus/pq-epoch-prover-hook.md) sections 6 and 7.
- **Reason:** a succinct recursive STARK prover and verifier for leanSig is not built. Option B binds the same public inputs (Section 5.3) with signed attestations, so the header and sidecar format stay the same.
- **Future:** yes. A STARK backend registers under its own `prover_scheme_id` through the `external` slot; this is the planned STARK epoch prover work for 5150. Until then, do not call Option B a STARK. It proves nothing beyond a quorum of signatures.
- **Paper:** no correction; the paper describes the target. Document Option B as the interim system.

## 5. History: 5150 passed through v0.5

- **Paper:** not specific to 5150. Section 9.1 describes P0, P1, P2 stages.
- **Implemented:** the v0.5 stages (`pqV05Stage1Block` to `pqV05Stage4Block`, `crates/xone-chainspec/src/lib.rs`, keys verified) ran first. Then `pqV06SealProofBlock` at 29,250 and `pqLeanSigV06Block` at 31,050 (values from [`v06-activation-record.md`](v06-activation-record.md); **unverified** against the live genesis, which is not in this repository).
- **Reason:** the chain existed before WP v0.6; a chain cannot rewrite blocks it already sealed. A node that syncs 5150 from genesis must verify earlier blocks under v0.5 rules and later blocks under v0.6 rules.
- **Future:** cannot change without a re-genesis. The older rules stay in the code for this reason.
- **Paper:** no correction. A chain born at v0.6 skips these stages by owner requirement.

## 6. Epoch length: 90 blocks, not 900

- **Paper:** Section 2.1, Table 2: epoch 900 blocks.
- **Implemented:** 5150 uses 90-block epochs as a fast devnet. QNet 5051 keeps 900. Evidence: row A is block 29,250 = 90 x 325 and row B is 31,050 = 90 x 345 in the activation record (verified arithmetic). The 5150 genesis file itself is not in this repository, so the `epoch` value is **unverified** in code.
- **Reason:** short epochs exercise epoch switches, key snapshots and rows often. The devnet profile uses one tenth of mainnet epoch-derived heights.
- **Future:** none. The owner decided on 26 Dec 2026 that 90 is permanent on 5150; the default profile stays 900.
- **Paper:** no correction.

## Other differences already recorded elsewhere

Scheme parameters other than the hash (Winternitz base 8, dimension 46, tree height 2^32, 52-byte key, 2,540-byte signature), `PQRegistry` compiler and storage slots, the `0x0101` input cap and the pre-freeze rotation rule are listed in [`pq-v06-params.md`](../../spec/consensus/pq-v06-params.md) and [`pq-v06-normative-alignment.md`](../../spec/consensus/pq-v06-normative-alignment.md).

## Decisions (owner, 26 Dec 2026)

1. Correct the paper to Poseidon1, the `+1` leaf offset and the chain ID in the tag. **Decided.**
2. Keep all three on later 5150 forks. **Decided.**
3. 90-block epochs on 5150 are permanent; the default profile stays 900. **Decided.**

## Paper corrections and changelog

The paper source is not in this repository (the repository holds only the older revision 4 plan, which is not WP v0.6). The edits below are for the paper owner to apply to the v0.6 source. Mark this list done when the paper carries them.

| Paper section | Edit | Why |
|---|---|---|
| 2.3 and Appendix B (parameters) | "Poseidon2 over KoalaBear" becomes "Poseidon1 over KoalaBear" | The pinned upstream leanSig instance exists only over Poseidon1 |
| 5.5 (leaf rule) | `leaf = 1 + (round - activationRound) * 4 + msgType` with `3 = epoch attestation`; add "leaf 0 is reserved for proof of possession (Section 6.2)" | The literal formula reuses leaf 0, so one one-time leaf would sign two messages |
| Appendix B (domain tag) | `"XDPoS-PQ-consensus/v1" \|\| chain_id_be8 \|\| msgType \|\| hash` | Without the chain ID a signature replays on another chain |
| 2.1, Table 2 (optional note) | State that the 5150 devnet uses 90-block epochs | Stops a reader from taking 5150 as a 900-block chain |

## Keeping this page current

Update the matching row whenever a 5150 fork changes one of these rules: the consensus-signature switch to `0x0017` (rows 2 and 3 become live in blocks), and a STARK epoch prover (row 4).
