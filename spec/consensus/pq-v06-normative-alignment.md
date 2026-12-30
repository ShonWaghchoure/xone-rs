# XDPoS PQ Consensus v0.6: Normative Alignment Notes

> **Status:** Alignment record between white paper v0.6 (December 2026) and this repository.
> **All differences from the paper:** one page, with reasons and status, in `docs/pq/chain-5150-vs-wp-v06.md`.
> **Activation rule:** Nothing here alters an existing scheme id, v0.5 leaf rule, or live
> verification path, and nothing activates on any live network (mainnet 50, Apothem 51, or
> QNet 5051) without an explicit fork-block decision by the owner.

White paper v0.6 and this repository differed on five normative details. This note pins the
xOneRS reading of each one so clients, contracts, and operators use the same bytes before P0
key registration opens.

## 1. Leaf 0 Is Reserved for Proof of Possession (Sections 5.5 and 6.2)

- The literal Section 5.5 formula `leaf = (round - activationRound) * 3 + msgType`
  (`0 = seal, 1 = vote, 2 = timeout`) gives leaf `0` to `(activationRound, seal)`.
- Section 6.2 requires proof of possession to use a dedicated leaf outside the consensus range,
  and `PQRegistry` accepts an XMSS proof of possession only at leaf `0`
  (`crates/xone-consensus/contracts/PQRegistry.sol`, `_checkPopLeaf`).
- If a validator signed its proof of possession at leaf `0` and later signed
  `(activationRound, seal)` at leaf `0`, the one-time key of leaf `0` would be reused.
- **Pinned rule:** consensus leaves use `leaf = 1 + (round - activationRound) * 4 + msgType`
  (stride 4), keeping the v0.6 slot order `0 = seal, 1 = vote, 2 = timeout`, with
  `3 = epoch attestation` in the fourth slot of each round. Leaf `0` stays reserved for
  proof of possession, as in v0.5 (`spec/consensus/pq-v05-params.md` section 3.3). The stride
  is 4, not the paper's 3, because each round also carries one epoch-attestation leaf; with
  stride 3 that leaf would land on the next round's seal leaf. An earlier revision of this
  section wrote stride 3; the code (`V06_LEAVES_PER_ROUND = 4`) and the vectors use stride 4.
  From the leanSig consensus row, `activationRound` is `r0` of activation rule 2
  (`pq-v06-params.md` section 6).
- Code: `crates/xone-pq-profile/src/v06.rs`. `V06LeafRule::with_pop_leaf_zero` is the only
  constructor, the fields are private, and the earlier no-offset constructor is removed.
  `V06LeafRule::check_consensus_leaf` rejects leaf `0` and any leaf that does not match the
  claimed `(round, msg_type)`. The consensus verifier uses the same formula in
  `crates/xone-evm/src/pq_leansig.rs` (`consensus_leaf`, `LEAVES_PER_ROUND = 4`).
- Vectors: `spec/pq/vectors/leaf_rule_v06.tsv`. The `expected_pop_reserved` column is the
  normative value; `expected_literal` is kept only to show the paper formula and is always one
  less than the normative leaf.

## 2. Domain Tags (Sections 6.2, 6.3, Appendix B)

- **Consensus messages.** Appendix B proposes `"XDPoS-PQ-consensus/v1" || msgType || hash`,
  which omits `chain_id`. A signature made on one chain would then verify on another.
  **Pinned rule:** the canonical v0.6 consensus signing input is
  `"XDPoS-PQ-consensus/v1" || chain_id_be8 || msgType || hash_32`
  (`domain_preimage_with_chain_id`, Operational Considerations section 3).
  `domain_preimage_literal` stays only as a comparison with the paper text and is not canonical.
- **Registry signatures.** Sections 6.2 and 6.3 name `"XDC-PQ-REG"` and `"XDC-PQ-ROTATE"`.
  `PQRegistry` uses one tag per signature site, each bound to `chain_id`, the registry address,
  the subject, and a nonce:

  ```text
  digest = keccak256(abi.encodePacked(
      uint8(bytes(tag).length), tag, uint64(block.chainid), address(this),
      abi.encode(subject, nonce, payload)))
  ```

  | Function | Signature | Domain tag in `PQRegistry.sol` |
  |---|---|---|
  | `registerOwnerPQ` | New cold `owner_pq` proof of possession | `XDC-PQ-V05-REG-OWNER` |
  | `registerVoterPQ` | New `voter_pq` proof of possession | `XDC-PQ-V05-REG-VOTER` |
  | `registerCandidatePQ` | Candidate ECDSA co-signature | `XDC-PQ-V05-REG-CAND-ECDSA` |
  | `registerCandidatePQ` | Candidate PQ proof of possession (leaf 0) | `XDC-PQ-V05-REG-CAND-POP` |
  | `registerCandidatePQ` | Cold `owner_pq` consent | `XDC-PQ-V05-REG-CAND-OWNER` |
  | `rotateOwnerPQ` | Current `owner_pq` / new proof of possession | `XDC-PQ-V05-ROT-OWNER` / `XDC-PQ-V05-POP-OWNER` |
  | `rotateVoterPQ` | Current `voter_pq` / new proof of possession | `XDC-PQ-V05-ROT-VOTER` / `XDC-PQ-V05-POP-VOTER` |
  | `rotateCandidatePQ` | Current `candidate_pq` or cold `owner_pq` / new proof of possession | `XDC-PQ-V05-ROT-CAND` / `XDC-PQ-V05-POP-CAND` |
  | `revokeCandidatePQ` | Cold `owner_pq` revocation | `XDC-PQ-V05-REVOKE-CAND` |
  | `onboardPQNewcomer` | Newcomer cold `owner_pq` and candidate proof of possession | `XDC-PQ-V05-ONBOARD-NEWCOMER` |
  | `requestExitPath2` | Legacy owner exit | `XDC-PQ-V05-EXIT-PATH2` |

  The `V05` in these tags is part of the deployed contract text. Clients that build registry
  signatures must use these exact tags, not the shorter paper names.

## 3. Pre-Freeze Candidate Rotation (Section 6.3)

- Section 6.3 allows a pre-freeze candidate rotation to be authorized by the owner and
  candidate ECDSA keys.
- `PQRegistry.rotateCandidatePQ` (`PQRegistry.sol`, lines 248 to 295) is post-quantum only:
  it accepts the cold owner PQ key or the current effective candidate PQ key, plus the new
  key's leaf-0 proof of possession, and checks no ECDSA signature, before or after the freeze.
- **Recorded xOneRS position:** keep `rotateCandidatePQ` post-quantum only. An ECDSA recovery
  path would let anyone who can forge the candidate's ECDSA key, including a future quantum
  adversary replaying a pre-freeze transaction, replace the candidate key. Adding such a path
  would change deployed contract behavior, so it needs an explicit owner decision; until then
  the contract stays as it is.

## 4. `PQRegistry` and `PQ_VERIFY` (`0x0101`) (Section 6.5, Table 7)

| Item | Paper Table 7 | This repository |
|---|---|---|
| Compiler | Solidity `0.8.24` | `pragma solidity 0.8.28` (`PQRegistry.sol` line 2); pinned `solc 0.8.28+commit.7893614a` |
| Fixed storage slots | `0-9` | `0-13`: slots `0-9` as before, plus `10` `legacyOwnerBound`, `11` `isVault`, `12` `ownerNonces`, `13` `voterNonces` (`PQRegistry.sol` lines 85 to 88) |
| `0x0101` input cap | `24 KB` | `24 KiB` (`PQ_VERIFY_MAX_INPUT`) before `pqVerifyExtendedBlock`; `64 KiB` (`PQ_VERIFY_MAX_INPUT_EXTENDED`) from `pqVerifyExtendedBlock` (`crates/xone-evm/src/precompiles.rs`) |

| Consensus scheme (Section 2.3, Appendix B) | leanSig, "Poseidon2 over KoalaBear", base 8, dimension 46 | `0x0017`: leanSig `c08a3bae` `SIGAbortingTargetSumLifetime32Dim46Base8`, **Poseidon1** over KoalaBear (the instance exists upstream only over Poseidon1); 52-byte key, 2,540-byte `leaf_le4 || SSZ` signature, 32-byte message (`spec/consensus/pq-v06-params.md` section 5); from `pqLeanSigV06Block` only |

The extended `64 KiB` cap lets the extended SLH-DSA parameter sets fit. The base `24 KiB` cap
still applies before that fork row.

## 5. `EpochProof` Wire RLP (Section 5.8)

- Section 5.8 lists 6 fields.
- `crates/xone-net/src/pq_epoch_proof.rs` keeps that 6-item list for v0.5
  (`CIRCUIT_VERSION_V05 = 1`): `[epoch, 1, last_block_hash, headers_root, pq_keys_root, proof]`.
- For v0.6 (`CIRCUIT_VERSION_V06 = 2`) it encodes a 7-item list that adds the public-inputs
  commitment of Section 5.3:
  `[epoch, 2, last_block_hash, headers_root, pq_keys_root, public_inputs_hash, proof]`.
  A zero `public_inputs_hash`, or any version or item-count mismatch, is rejected.
- See `spec/consensus/pq-epoch-prover-hook.md` section 7.3.

## 6. Checks

- `cargo test -p xone-pq-profile`: leaf vectors, the leaf-0 rejection tests, and domain
  preimage separation.
