# Design: recursive STARK epoch prover for leanSig `0x0017` (WP v0.6 sections 5.8 and 5.9)

As of 26 Dec 2026, the proposed epoch prover needs owner approval for its dependencies.
The implementation in `crates/xone-consensus/src/v2/pq_epoch_stark.rs` is a skeleton with a mock circuit.
The `pq-stark-epoch` feature is off by default and adds no dependencies. The proposal leaves consensus
bytes, chain rows and live nodes unchanged.

Labels: SOURCE-READ (read in a named file of this repository), ARITHMETIC, ESTIMATE (from general knowledge of the
projects, not measured here), OPEN (to check or measure before it is relied on). No figure below is a measurement.

## 1. What must be proved

SOURCE-READ: `EpochProverBackend` / `EpochProofVerifier` (`pq_epoch_prover.rs`), `spec/consensus/pq-epoch-prover-hook.md`
section 7 and the [leanSig parameter table](../../spec/consensus/pq-v06-params.md).

For epoch E, one proof that, for every block of E, the validators in that block's QC signer bitmap signed the block with
leanSig `0x0017` (Poseidon1 over KoalaBear, base 8, dimension 46, lifetime 2^32), under keys that belong to the epoch's
`PQKeysRoot`. The proof also chains to the proof of E-1. It is at most 512 KiB (`MAX_EPOCH_PROOF_BYTES`) and is made
by an ordinary full node, never a masternode.

Workload (ARITHMETIC): a QC needs at least 2/3 of 108 slots, so 72 signatures per block at the least and 108 at most.

| Epoch length | Blocks | Signatures (72 to 108 per block) |
|---|---|---|
| 90 | 90 | 6,480 to 9,720 |
| 900 | 900 | 64,800 to 97,200 |

The streaming default of 18 blocks / about 1,300 signatures per batch (`DEFAULT_BATCH_BLOCKS`, `DEFAULT_BATCH_SIGNATURES`)
gives 5 leaf batches for 90 blocks and 50 for 900.

## 2. Candidates

Requirement: the field is KoalaBear (`p = 2^31 - 2^24 + 1`) and the hash is Poseidon1 (widths 16 and 24), because that is
what leanSig `c08a3bae` uses. A different field means emulating KoalaBear arithmetic inside the circuit: possible, but
much more costly, so it counts against a candidate.

| Candidate | Licence (ESTIMATE, confirm in the tag) | KoalaBear + Poseidon1 | Recursion | Maturity | Proof size / prover time (ESTIMATE) |
|---|---|---|---|---|---|
| **Plonky3** (`p3-*` crates) | MIT / Apache-2.0 | Yes. `p3-koala-bear`, `p3-poseidon1`; already pinned at `369449ef` through leanSig in `xone-evm` (`pq-devnet`) | A toolkit, not a product: a recursive verifier AIR is written by the user or taken from a separate recursion project (OPEN: which one, which commit) | Production use inside other zkVMs; API moves between commits | FRI proofs of 100 to 300 KiB after final compression; seconds per 2^20 rows on 8 cores |
| leanMultisig `e2592df4` (leanEthereum, Apache-2.0) | Yes: KoalaBear, Poseidon, WHIR. Its `leansig_wrapper` is our instance (V = 46, base 8, target sum 200, lifetime 2^32). leanVM `main` after `c2ca69cb` is another field and proves leanXMSS, not leanSig: do not follow `main` | Built-in single-message recursion and a multi-message merge of up to 16 (message, leaf) pairs | Side line, unaudited | Measured on a real epoch: [lab-results-2026-12-28-stark-epoch.md](lab-results-2026-12-28-stark-epoch.md) |
| SP1 (Succinct) | MIT / Apache-2.0 | Plonky3 based, KoalaBear in recent versions (OPEN: tag) | Yes (shrink, wrap) | Production | RISC-V guest running leanSig verify: slowest per signature, smallest integration work |
| OpenVM (Axiom) | MIT / Apache-2.0 | Plonky3 based, BabyBear (OPEN: KoalaBear support) | Yes (continuations + aggregation) | Production | Like SP1 |
| RISC Zero | Apache-2.0 | BabyBear, not Poseidon1-KoalaBear | Yes | Production | Field mismatch: reject |
| Stwo | Apache-2.0 | Mersenne-31 circle field: not KoalaBear | Partial | Fast-moving | Field mismatch: reject |
| Winterfell / Miden | MIT | Other fields | Limited | Mature but other fields | Field mismatch: reject |

Notes:
- A zkVM guest (SP1, OpenVM) verifies leanSig in plain Rust, so it needs no custom circuit, but each hash costs far more
  than in a dedicated AIR, and a node would carry a large toolchain.
- Every one of these libraries pulls a large new dependency tree. The release-tree rule (`ci/check-release-tree.sh`)
  and `ci/check-leanvm-deps.py` must be re-read before any is allowed in a release build.

## 3. Recommendation

**Update 28 Dec 2026: superseded.** leanMultisig `e2592df4` aggregates our exact leanSig instance over KoalaBear, so the
track reuses it instead of a custom AIR (prototype `labs/pq/stark-epoch`, figures in
[lab-results-2026-12-28-stark-epoch.md](lab-results-2026-12-28-stark-epoch.md)). The Plonky3 AIR below stays the fallback.

**Plonky3 with a custom AIR over KoalaBear and Poseidon1, FRI commitments with Poseidon1 Merkle hashing, and a recursive
verifier AIR for the merge.**

Why: it is the only candidate that matches leanSig's field and permutation exactly, it needs no field emulation, its field
and Poseidon1 crates are already pinned in this repository, and a dedicated AIR is the cheapest way to prove about 250
Poseidon1 permutations per signature (ESTIMATE: 46 chains with up to 7 steps each, a depth-32 Merkle path, the target-sum
encoding). Risk, stated plainly (OPEN): Plonky3 has no recursion product of its own. If a recursion library cannot be
pinned in week 1, fall back in this order: (a) two-level proof without recursion (a few leaf proofs of fixed size, sum
checked against the 512 KiB cap); (b) SP1 or OpenVM guest, accepting a slower prover.

### 3.1 In-circuit hashes

The keys root and the consensus message use Keccak-256 today (`pq_keys_root.rs`: leaf, node and padding are `keccak256`;
message is `keccak256("XDPoS-PQ-consensus/v1" || chain_id || msgType || hash)`). Two ways:
1. **Keccak AIR** (`p3-keccak-air`): no consensus change. Cost is small, because key membership is proved once per
   validator, not once per signature (108 paths of depth 7 = 756 permutations), plus one message hash per block
   (900 per epoch).
2. A Poseidon1 mirror of the keys root in `PQRegistry`: a consensus change. Not recommended now.

Recommended: option 1.

### 3.2 Public inputs (every one bound)

The verifier builds all public values from its own canonical chain; nothing comes from the proof.

| Input | Source | How it is bound |
|---|---|---|
| `epoch` | epoch number | public value; also in the envelope |
| `last_block_hash` | last canonical block of E | public value (8 limbs of 31 bits are not needed: 32 bytes as 11 KoalaBear limbs) |
| `headers_root` | `compute_headers_root` over the epoch's header hashes | public value; the circuit absorbs each block hash (Keccak AIR, one call per header chain link) and checks the root |
| `pq_keys_root` | `PQRegistry` slot 7 at the start of E | public value; the Keccak AIR checks each used key against it |
| `next_pq_keys_root`, `key_switch_index` | gap-block rotation, `None` in the steady state | public values with a flag; blocks below the index use `pq_keys_root`, the rest use the next root. Canonical encoding rule of the hook spec 7.1 stays |
| `block_signer_bitmaps` | the `ExtraFieldsV3` QC bitmap of each header, 14 bytes each | public value: a root over the bitmaps (the verifier recomputes it from headers); the circuit checks that exactly the set bits have a signature |
| `prev_epoch_proof_hash` | accepted proof of E-1 (zero for the first) | public value: chains the epochs; and the previous proof's own recursive verification is optional (section 5) |
| circuit version | `3` | in the binding digest and in the wire list |

The wire commitment stays the existing `public_inputs_hash` (hook spec 7.2), which covers epoch, last block hash, headers
root, keys roots, switch index and the bitmaps root. The skeleton's `stark_binding` adds the circuit version and
`prev_epoch_proof_hash` to it. Tests show that changing any one of them breaks verification.

## 4. Streaming batches and recursive merge

1. While epoch E runs, the full node groups blocks into leaf batches (`StreamingBatchConfig`: 18 blocks or 1,300
   signatures, whichever comes first; `EpochProverBackend::prove_batch`). A batch proves: each signature verifies under
   the key of its slot, the slot is in the active keys root, the bitmap matches, the block hashes extend the previous
   batch's last hash.
2. Each leaf proof exposes `(epoch, first_index, count, start_hash, end_hash, bitmaps_subroot, keys_root, sig_count)`.
3. At epoch commit, `merge_batches` folds leaves with a binary tree: a merge proof verifies two child proofs (the
   recursive verifier AIR) and checks `left.end_hash == right.start_hash` and that the index ranges are adjacent.
   Depth is 3 for 5 leaves and 6 for 50. The root proof is then compressed (smaller FRI blowup or a final wrap) to fit
   512 KiB.
4. Leaves are made one at a time on a low-priority pool (`--pq.epoch-prover.threads`, 1 to 4). Only merges are left at
   commit, so latency after the epoch ends is the merge depth, not the epoch length.
5. A prover outage delays pruning only; the circuit breaker of the daemon already stops after 3 failures.

## 5. Circuit version and fork row

- Wire `CircuitVersion`: v0.5 = 1, v0.6 Option B = 2, **leanSig STARK = 3** (`CIRCUIT_VERSION_STARK_LEANSIG`).
  `crates/xone-net/src/pq_epoch_proof.rs` today rejects any other value, so it needs a v3 arm (7-item list as in v2) in
  the same change that adds the verifier. Prover scheme id: **`0x0103`** (`EPOCH_PROVER_STARK_SCHEME_ID`); Option B stays
  `0x0102`.
- Fork row: **`pqStarkEpochBlock`** (proposed), a `ForkBlock` in `xone-chainspec` next to `pqV06SidecarBlock`, `Never`
  everywhere, including chains 50 and 51, and set only by an owner-approved height on 5150. It is not added in this
  change: it must come with the chain-spec golden vectors and the circuit.
- Rule: an epoch whose first block is at or past the row uses circuit version 3 and must carry a STARK proof;
  an epoch before the row, or one the row falls inside, keeps its version. Unknown versions fail closed.
- Honest naming: Option B proofs are never reported as STARKs. The RPC reports the scheme id with each proof.

## 6. Earlier epochs under Option B

The accepted circuit version is chosen per epoch from its first block against the row (hook spec 7.4). So:
- Epochs before the row verify with `OptionBEpochProofVerifier` exactly as today (version 1 or 2). Nothing is re-proved.
- Epoch E at the row's first full epoch carries `prev_epoch_proof_hash` of an Option B proof. That is a hash of bytes, so
  it is valid; the STARK does not verify the previous proof inside the circuit for that first epoch.
- A new node that wants one small proof of all history cannot get it from Option B epochs: it checks them one by one, or
  trusts a checkpoint, until a later optional "history re-proof" fills the gap (OPEN; not in this item).
- Both verifiers are registered at once (`EpochProverBackends` keyed by scheme id), and the daemon picks the backend by
  the epoch's version.

## 7. Dependencies to add (owner approval needed; none added now)

Allowed set today: only `lean_xmss` and `keccak256` from leanVM, and leanSig `c08a3bae` with Plonky3 `369449ef` behind
`pq-devnet` in `xone-evm` (`ci/check-leanvm-deps.py`; changing the set is an owner decision).

| Crate | Why | Note |
|---|---|---|
| `p3-uni-stark`, `p3-air`, `p3-matrix`, `p3-fri`, `p3-commit`, `p3-challenger`, `p3-merkle-tree`, `p3-symmetric`, `p3-dft` | prover and verifier of the custom AIR | same Plonky3 commit as the one already pinned, so no second Plonky3 version |
| `p3-keccak-air` | Keccak membership and message hashing in the circuit (section 3.1) | same commit |
| a Plonky3 recursion crate | the merge step (section 4) | OPEN: none chosen; needs a pinned commit, a licence check and a read of its verifier |
| `p3-koala-bear`, `p3-poseidon1`, `p3-field` | already present through leanSig | no change |

Conditions I suggest: pin by git `rev`; Cargo feature `pq-stark-epoch`, off by default, never in `bin/xone` default or in a
release build until the owner says; extend `ci/check-leanvm-deps.py` and `ci/check-release-tree.sh` with the new names in
the same PR; run `cargo deny` / the CBOM check; verifier-only builds (no prover code) for light clients are a goal.

## 8. Benchmark plan

Host: a quiet non-masternode full-node class machine, one run at a time, disk cap stated per run (the build host rules
of the swarm apply). Record: commit of this repo, Plonky3 and recursion commits, CPU model, threads, RAM.

| Test | Inputs | Measure |
|---|---|---|
| B1 leaf batch | 18 blocks, 72 and 108 signers; 1,300 signatures | proving time, peak RSS, proof size |
| B2 merge | two leaves, then 5 (90-block epoch) and 50 (900-block epoch) | time per merge, tree total, peak RSS |
| B3 final proof | after compression | bytes (cap 524,288), verifier time (target: under 100 ms, OPEN) |
| B4 epoch fit | 90 and 900 blocks at the 2-second block time | does leaf + merge time stay under the epoch time (180 s and 1,800 s); report the slack |
| B5 Keccak AIR | 108 membership paths + 900 message hashes | share of total time |
| B6 negative | tampered proof, wrong input, wrong version | rejection and time to reject |
| B7 comparison | same epoch through the fallback (section 3) if reached | size and time ratio |

Output: one table per test in `docs/pq/lab-results-<date>-stark-epoch.md`, with the command and the raw numbers. No size
or time claim in any doc until that file exists. Threshold to continue: B3 under 512 KiB and B4 within the epoch; if the
900-block case misses B4, record that as an open difference (the issue allows "where possible").

## 9. Plan after this change

1. Owner approves section 7. 2. Leaf AIR for one signature, with upstream leanSig vectors. 3. Batch AIR and Keccak
membership. 4. Recursion and merge. 5. `xone-net` v3 arm, `pqStarkEpochBlock` row with golden vectors (off by default). 6.
Bench (section 8). 7. Verification vectors and tracking issues for the other xOneSH clients. 8. Owner-approved 5150
height, one node at a time, live receipts.

## 10. What the skeleton does and does not do

Does: own scheme id `0x0103`, circuit version 3 constant, one binding digest over all public inputs, size cap, fail closed
on wrong scheme, version, binding, truncation and a job without v0.6 inputs; a `StarkCircuit` trait where the real prover
plugs in; tests with a mock proof. Does not: link any prover, touch `xone-net`, `xone-chainspec` or any daemon flag, or
register the backend (`--pq.epoch-prover.backend=external` is still refused without one).
