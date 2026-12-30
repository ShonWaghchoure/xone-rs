# WP v0.6 Compact Block Format, Consensus Sidecar, and On-Chain Epoch Proofs

> **Status:** Devnet-only specification implementing XDPoS Post-Quantum Consensus White Paper v0.6
> sections 5.2, 5.3, and 5.8. Gated behind the devnet-only fork row `pqV06SidecarBlock`
> (`ChainSpec::pq_v06_sidecar_block`). Mainnet and Apothem use `ForkBlock::Never`.
> With `pq-devnet`, the [built-in QNet genesis](../../crates/xone-chainspec/genesis/qnet.json)
> sets the transition at block 16,200. Check the [block zero hash](../../crates/xone-chainspec/genesis/qnet-forks.json)
> before applying that height to a chain with ID 5051.

## 1. Fork Gating and Backward Compatibility

- Header decoding keeps the pre-v0.6 rules unless `pqV06SidecarBlock` is `At(fork)` and the
  header's own number is at or after `fork`. Only then does a decoder read trailing slot 9
  (`epoch_proof_hash`) or pick the XDC layout for an ambiguous header whose `extraData` is a valid
  Extra v3. Before `fork`, and whenever the row is `never`, a header with slot 9 is rejected as
  non-canonical, exactly as a build without WP v0.6 rejects it (`Header::decode_pq_v06`,
  `decode_for_layout_pq_v06`). Header verification also refuses a header that carries
  `epoch_proof_hash` before the fork as an unsealed field.
- Before `pqV06SidecarBlock`, headers use `ExtraFieldsV2` (version byte `2`), inline QC
  signatures, raw seal signature in `header.validator`, and omit `epoch_proof_hash`. All
  pre-fork headers remain byte-identical in RLP encoding and block hash.
- From `pqV06SidecarBlock`, blocks use `ExtraFieldsV3` (version byte `3`), `Validator = hash(seal)`,
  `ConsensusSidecarPayload` carried inside the `0xe5` sidecar frame, and optional
  `epoch_proof_hash` committing to at most one epoch proof carried in the block body.

## 2. Header Extra v3 Layout

`header.extra_data` is `0x03 || rlp([round, quorum_cert_v3])` where `quorum_cert_v3` is:

| Field | Type | Rule |
|---|---|---|
| `proposed_block_info` | `BlockInfo` | `[hash, round, number]` |
| `gap_number` | `u64` | Gap block number of the active epoch |
| `signer_bitmap` | `[u8; 14]` | 108-slot bitmask (bit `i` = `(bitmap[i / 8] >> (i % 8)) & 1`); top 4 bits of byte 13 (`0xF0`) MUST be zero |
| `sigs_root` | `B256` | Domain-separated commitment over sidecar QC signatures and seal signature |

Maximum encoded `Extra v3` length: `MAX_V3_EXTRA_SIZE = 512` bytes.

### 2.1 `SigsRoot` Computation

```text
sigs_root = keccak256(
    "XDC-PQ-V06-SIGS-ROOT-V1"
    || u32_be(qc_sigs.len())
    || (u32_be(sig_i.len()) || sig_i) for each sig_i in qc_sigs
    || u32_be(seal_sig.len())
    || seal_sig
)
```

### 2.2 Header `Validator` Field and Seal Hash

- `header.validator` stores `keccak256(seal_sig)` (32 bytes) rather than the raw PQ seal signature.
- The proposer seals the V2 form of the header before `extra_data` becomes Extra v3: it signs
  `v2_sig_hash` of the header with `extra_data` = `ExtraFieldsV2` carrying the QC signatures
  (Stage P1 halves joined as `ecdsa || pq`), and ships the raw `seal_sig` in the block's
  `ConsensusSidecarPayload`. `header.hash_no_validator()` of the v0.6 header cannot be the signed
  digest, because it covers `sigs_root`, which commits to the seal
  (`xone_net::pq_sidecar::v06_proposer_seal_digest`).
- Fields the seal covers: every field of `v2_sig_hash` (the 15 standard fields with the V2
  `extra_data`, `validators`, `penalties`, the base fee) and, with `balSealBlock`, the block access
  list hash. `validator` is fixed by the seal itself, and `extra_data` v3 (`signer_bitmap`,
  `sigs_root`) by the QC signatures and the seal. `epoch_proof_hash` is not covered before
  `pqV06SealProofBlock`: a relayer can strip or swap the body's epoch proof and keep the seal,
  which makes a twin with another hash. From `pqV06SealProofBlock` (devnet-only row,
  `Never` by default) the signed digest is `keccak256(v2_sig_hash || epoch_proof_hash)`
  (`xone_net::pq_sidecar::v06_seal_binds_proof`), so every field in `header.hash()` is covered.
- Because `header.extra_data` commits only to `signer_bitmap` and `sigs_root` and `header.validator`
  commits only to `keccak256(seal_sig)`, `header.hash()` is completely invariant after sidecars
  are pruned.

### 2.3 Header `EpochProofHash` Field

- `header.epoch_proof_hash: Option<B256>` is encoded as optional trailing slot 9 (after
  `slot_number`) on `HeaderLayout::Xdc` only.
- When `None` (all pre-v0.6 headers), the field is omitted from RLP so pre-fork hashes are unchanged.
- On v0.6 blocks: `Some(B256::ZERO)` when no epoch proof is included in the block body, or
  `Some(keccak256(proof_bytes))` when one epoch proof is included.

## 3. ConsensusSidecar Payload on `0xe5`

Inside the `0xe5` chunk payload, a v0.6 consensus sidecar is encoded as:

```text
"XONESC06" || rlp([block_hash, qc_sigs, seal_sig])
```

Limits enforced before decoding:
- Total payload size: `<= 1 MiB` (`MAX_CONSENSUS_SIDECAR_BYTES`, 8 chunks of 128 KiB). This holds
  108 backup-family QC signatures (7,953 bytes each) and the seal. Before the sidecar cap was raised, the cap was 512 KiB,
  which held 65 backup signatures, so a chain with a quorum of 66 or more stopped at
  `pqBackupSwitchBlock`. Every valid sidecar of the ML-DSA families is below 512 KiB, so the larger
  cap changes no block before the backup switch, and none after it with a quorum of 65 or less.
- `qc_sigs.len() <= 108` (`MAX_SIDECAR_QC_SIGS`), and `qc_sigs.len() == popcount(signer_bitmap)`.
- `seal_sig` must be non-empty.
- A proposer checks its own sidecar against these limits before it signs the proposal. If the
  sidecar does not encode, the proposer logs an error and makes no block in that round.
- The TC sidecar and the certificate answer have their own limits and chunks
  (`pq-v06-tc-syncinfo.md`); this section does not apply to them.
- Verification rejects the block if `block_hash != header.hash()`, `compute_sigs_root(qc_sigs, seal_sig) != extra_v3.quorum_cert.sigs_root`, or `header.validator != keccak256(seal_sig)`.
- The number of `qc_sigs` items is counted from the RLP list header before the signatures are
  decoded, so a sidecar with more than 108 QC signatures is refused before they are copied.
- `qc_sigs[i]` is the QC signature of the `i`-th set bit of `signer_bitmap`, counted from slot 0.
- The structural checks above (count, `SigsRoot`, seal hash) do not check the signatures
  themselves. Import verifies every QC signature against its slot's key, at least the
  certificate threshold of distinct signers, and the proposer seal over the digest of section
  2.2 with `xone_net::pq_sidecar::verify_extra_v3_sidecar`; the scheme verifier is supplied by
  the caller. The same function serves verifiers outside the node (see
  [pq-v06-external-verification.md](pq-v06-external-verification.md) section 4).
- The slots and vote keys of a QC are those of the epoch of the parent block, and `gap_number` must
  be the gap block of that epoch. The seal key is that of the header's own epoch when the header
  opens an epoch, and that of the parent's epoch otherwise (`v2::epoch_switch::seal_gap`). Each
  epoch is found on the header's own chain: first in the blocks before it in the same sync batch or
  branch, then in the imported history.

## 4. On-Chain Epoch Proof Inclusion and Pruning

- A proposer includes at most **one** epoch proof per block body, selecting the **oldest unproven
  epoch** first.
- Placement: from `pqV06SidecarBlock`, the block body RLP is
  `[transactions, uncles, withdrawals?, epoch_proof?]`. `epoch_proof` is the optional last item,
  after `withdrawals` (a `0x80` placeholder stands for absent withdrawals), encoded as
  `rlp([epoch, proof_bytes])`. It is omitted when the block carries no proof, and it is never
  present before `pqV06SidecarBlock`. `BlockBody` encodes and decodes it
  (`xone_consensus::verify::Body::epoch_proof`), and block import checks it against the header.
- `BlockEpochProof` carries `(epoch, proof_bytes)` with `1 <= proof_bytes.len() <= 512 KiB`.
- Validation requires:
  - If `Some(proof)` is in the body: `header.epoch_proof_hash == Some(keccak256(proof.proof_bytes))`.
  - If `None` is in the body: `header.epoch_proof_hash` is `None` or `Some(B256::ZERO)`.
- Canonical form from `pqV06SidecarBlock`: a v0.6 block writes `epoch_proof_hash = Some(0)` when it
  carries no proof, so the field is present. `None` (slot 9 omitted) stays valid only for blocks
  before the fork.
- On commit, the node records `epoch -> (block_number, proof_hash)` in `EpochProofInclusionIndex`.
- Pruning (local storage, not a consensus rule): a non-archive node drops the sidecars of a
  proved epoch `E` once the proof of `E` is final, that is, once the block that commits it is at or
  below the XDPoS committed block. The node checks this on every import and head change, so the
  sidecars go when the proof is final rather than when the 32 MiB store cap evicts them. A commit
  that a reorg removes before it is final leaves `E` unproven and its sidecars kept, and the node
  offers the proof again to its proposer and to peers if it still proves `E` on the new chain. An
  archive node (`--gcmode archive`) keeps every sidecar. Sidecars of unproven epochs keep the retention
  rule of the `0xe5` page.
- Cross-client vectors for the rules of sections 2 to 4 are in
  [`spec/pq/vectors/block-format-v06.json`](../pq/vectors/block-format-v06.json) (runner:
  `crates/xone-net/tests/v06_block_vectors.rs`, `--features pq-devnet`).
- `EpochProofInclusionIndex` keeps the first committed record of an epoch. A reorg drops the
  records of blocks above the fork block (`reorg_above`), so those epochs can be proved again.
