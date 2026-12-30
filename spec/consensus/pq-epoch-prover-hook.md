# Epoch Prover Hook for Non-Masternode Full Nodes (DRAFT)

> **Status:** Internal devnet design for the XDPoS PQ Consensus v0.5 design, section 5.9
> (in-client epoch prover on ordinary full nodes, never on masternodes). This note covers only the
> hook: job input, proof envelope, role guard, bounded queue and the pluggable backend and
> verifier traits. No prover is linked and no proof is generated or verified by this hook.
> Nothing here activates on any live network without a fork-block decision by the owner.

## 1. Role guard
Only a non-masternode full node may enqueue or run epoch proof jobs. A node that is an active
masternode signer refuses both, so proving never competes with the 2-second block and vote path.

## 2. Job input: EpochProofInput
| Field | Meaning |
|---|---|
| epoch | epoch E whose history is proved |
| pq_keys_root | PQKeysRoot committed for E (PQRegistry slot 7) |
| prev_epoch_proof_hash | hash of the accepted proof of E-1, or zero for the first |
| sidecar_commitment | commitment over the epoch's consensus sidecars |
| quorum_cert_count | number of QCs in E, 1..=4096 |

A job with a zero pq_keys_root or a quorum_cert_count outside 1..=4096 is refused.

## 3. Proof envelope: EpochProofEnvelope
| Field | Rule |
|---|---|
| version | 1 |
| epoch | epoch proved |
| pq_keys_root | must equal the committed PQKeysRoot of that epoch |
| prover_scheme_id | non-zero identifier of the proof system |
| proof_bytes | 1..=524288 bytes (512 KiB) |

Envelope checks are structural only. Cryptographic verification is delegated to an
EpochProofVerifier supplied by the driver.

## 4. Queue and scheduler
- At most 16 pending jobs; jobs are deduplicated by epoch.
- The driver takes the oldest pending job; the library spawns no threads and does no I/O.
- When an accepted proof for epoch E arrives from peers (epoch-proof messages 0xe6..=0xe8), the
  pending or running job for E is cancelled and later completions for E are discarded.
- A produced envelope is checked structurally and against the job's pq_keys_root, then passed to
  the verifier hook.

## 5. Constant-Time & Side-Channel Notes
Job inputs, envelopes and proofs are public data; no signing key enters the prover hook. The
test-only stub backend and verifier exist for unit tests and make no soundness claim.

## 6. Node daemon and operator flags
- `crates/xone-node/src/services/pq_epoch_prover.rs` holds `EpochProverDaemon`, the Option B
  driver. It owns an `EpochProverQueue` fixed to the full-node role and runs jobs on 1 to 4 named
  OS threads (`pq-epoch-prover-N`, default 1). The daemon is off by default and is not started
  unless `--pq.epoch-prover` is set.
- Every backend call, and the backend factory, runs inside `catch_unwind`. A panic is counted as a
  panicked and failed job; the worker and the node stay alive. After 3 consecutive backend
  failures or panics the circuit breaker opens: workers stop taking jobs and pending jobs stay
  queued.
- An accepted peer proof for epoch E cancels the pending or running job for E; a completion that
  arrives later is discarded. At most 16 jobs are pending.
- `bin/xone` flags: `--pq.epoch-prover` (default false), `--pq.epoch-prover.threads` (default 1,
  1..=4) and `--pq.epoch-prover.backend` (`option-b` by default, `external`, or `none`).
- Backend slot: `EpochProverBackend` / `EpochProofVerifier` are the hook. The built-in Option B
  prover (`OptionBEpochProver`, `prover_scheme_id` `0x0102`) is the default implementation.
  `external` is the slot for a succinct STARK backend: the embedding caller registers a
  backend factory and its verifier (`EpochProverBackends`) under that backend's own
  `prover_scheme_id`. No STARK backend ships in this build, so `external` without one is refused
  at start.
- Startup refusal, before P2P or consensus starts: `--pq.epoch-prover` on a validator/masternode
  signer (`--mine` or `--mine.shadow`) is refused. It is also refused while `--pq.epoch-prover.backend=none`
  or when `external` is selected without a registered backend. No stub backend is ever used
  outside tests.

## 7. WP v0.6 Public Inputs (Section 5.3)

White paper v0.6 section 5.3 requires every epoch proof backend (Option B quorum attestations and
any succinct STARK backend) to bind the same canonical public inputs for epoch `E`:

| Field | Type | Rule |
|---|---|---|
| `epoch` | `u64` | Epoch `E` being proved |
| `last_block_hash` | `B256` | Hash of the final canonical block of `E` (non-zero) |
| `headers_root` | `B256` | Domain-separated hash over the epoch's canonical header-hash chain (non-zero) |
| `pq_keys_root` | `B256` | Active `PQRegistry` slot-7 root at the start of `E` (non-zero) |
| `next_pq_keys_root` | `Option<B256>` | Post-gap-block `PQRegistry` root when a key rotation or masternode-set change takes effect within `E`; `None` otherwise |
| `key_switch_index` | `Option<u32>` | 0-based block index within `E` where `next_pq_keys_root` takes effect; `Some(i)` with `0 < i < block_count` iff `next_pq_keys_root.is_some()` |
| `block_signer_bitmaps` | `Vec<[u8; 14]>` | One 14-byte (108-slot) signer bitmap per proved block; top 4 bits of byte 13 (`0xF0`) MUST be zero |

### 7.1 Gap-block key-set change and rotation rule

- **Steady-state epoch:** In XDPoS V2, the masternode set and PQ key snapshot for epoch `E` are
  fixed at the gap block of epoch `E - 1`. When no key rotation or masternode-set change takes
  effect mid-epoch, `next_pq_keys_root = None` and `key_switch_index = None`, and every block
  index `0..block_count` verifies against `pq_keys_root`.
- **Mid-epoch gap-block switch (key rotation or masternode-set change):** When a rotation or
  masternode-set change activates at block index `i` (`0 < i < block_count`), the public inputs
  carry `next_pq_keys_root = Some(new_root)` (non-zero) and `key_switch_index = Some(i)`. Blocks
  `0..i` verify against `pq_keys_root` and blocks `i..block_count` verify against `new_root`.
- **Canonical encoding:** `next_pq_keys_root = Some(pq_keys_root)` is a no-op switch and MUST be
  rejected; a switch MUST change the key set (`new_root != pq_keys_root`), so every epoch key
  schedule has exactly one valid encoding and one `public_inputs_hash`.

### 7.2 Canonical commitments

- `signer_bitmaps_root = keccak256("XDC-PQ-V06-SIGNER-BITMAPS-ROOT-V1" || u32_be(len) || bitmap_0 || ... || bitmap_{len-1})`
- `public_inputs_hash = keccak256("XDC-PQ-V06-EPOCH-PUBLIC-INPUTS-V1" || u64_be(epoch) || last_block_hash || headers_root || pq_keys_root || opt_root(next_pq_keys_root) || opt_u32(key_switch_index) || signer_bitmaps_root || u32_be(block_count))`
  where `opt_root(None) = 0x00`, `opt_root(Some(r)) = 0x01 || r`, `opt_u32(None) = 0x00`, and `opt_u32(Some(i)) = 0x01 || u32_be(i)`.

### 7.3 Wire `EpochProof` `CircuitVersion` versioning

- `circuit_version == 1` (v0.5): 6-item RLP list `[epoch, 1, last_block_hash, headers_root, pq_keys_root, proof]`, `public_inputs_hash = None`. Existing v0.5 / QNet 5051 proofs are byte-identical.
- `circuit_version == 2` (v0.6): 7-item RLP list `[epoch, 2, last_block_hash, headers_root, pq_keys_root, public_inputs_hash, proof]`, requiring non-zero `public_inputs_hash`. Any arity or version mismatch fails closed.

### 7.4 Node rule and activation row

- **Activation row:** `pqV06SidecarBlock`. An epoch whose first block is at or past the row is a
  v0.6 epoch; every earlier epoch, and an epoch the row falls inside, stays v0.5. A node computes
  the public inputs from its own canonical chain when it records the epoch, and keeps
  `public_inputs_hash` with the committed epoch roots. v0.5 epochs keep no hash and their proofs
  verify exactly as before.
- **Signer bitmaps:** block `i` of the epoch contributes the `ExtraFieldsV3` QC `signer_bitmap` of
  its header. A header without one (block 0) contributes an all-zero bitmap.
  `block_signer_bitmaps.len()` equals the epoch length, which is also `quorum_cert_count`.
- **Gap-block key set:** `pqKeysRoot[E]` is written once, at the gap block of epoch `E - 1`, and
  slot 8 (`latestCommittedEpoch`) is monotonic, so no key-set change takes effect inside `E`. The
  node uses one root per epoch: `pq_keys_root = pqKeysRoot[E]`, `next_pq_keys_root = None`,
  `key_switch_index = None`. A rotation or masternode-set change at that gap block changes
  `pq_keys_root` and therefore `public_inputs_hash`. The two switch fields stay in the layout for a
  backend or chain that changes keys inside an epoch; verifiers check them as in 7.1.
- **Attestation digest:** for a v0.6 epoch each validator signs
  `keccak256("XDC-PQ-V06-EPOCH-ATTEST-V1" || base || public_inputs_hash)`, where `base` is the v0.5
  attestation digest. The prover and every verifier recompute it from the local
  `public_inputs_hash`, so a proof made for another signer set or key set fails.
- **Verification:** for a v0.6 epoch a wire proof must be `circuit_version == 2` and carry the
  locally computed `public_inputs_hash`; a block-body proof is checked against the same local
  hash. For a v0.5 epoch only `circuit_version == 1` is accepted. The accepted circuit version is
  chosen per epoch, so proofs of old epochs keep verifying after the row.
