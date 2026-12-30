# Lab results, 28 Dec 2026: STARK epoch proof of one real chain 5151 epoch with leanMultisig

Prototype: `labs/pq/stark-epoch` (feature `pq-devnet`, its own workspace). Design: [stark-epoch-prover-design.md](stark-epoch-prover-design.md).
Labels: MEASURED (this run), SOURCE-READ, ESTIMATE. Mainnet HOLD is unchanged; no chain row or live node was changed.

## Setup

| Item | Value |
|---|---|
| Aggregator | leanMultisig `e2592df4e30fdddbbf8ae26a333116c68cec7026` (leanEthereum, Apache-2.0), KoalaBear + WHIR, proven regime (124 bits), lockfile of that commit |
| Its leanSig | `devnet4` `15cbdd43`. Ours is `c08a3bae`: the scheme source files differ only in asserts and comments (SOURCE-READ) |
| Data | Chain 5151 epoch 360 (blocks 32,400 to 32,489): 90 seals + 870 QC signatures = 960 leanSig `0x0017` signatures, 13 keys, 180 (message, leaf) components. Read-only export: headers and keys over JSON-RPC, sidecars as the node's settled sidecar files (the running build predates `eth_getPqSidecar`) |
| Host | 20-thread Intel i5-13500, shared build host, load average 25 to 100 during the runs; prover pinned to 8 threads (`taskset -c 0-7`), `nice -n 19` |
| Command | `export_epoch.py RPC SIDECARS 360 90 180 epoch.json`; `pq-lab-stark-epoch epoch.json LOG_INV_RATE PER_CHUNK` |

The host was busy, so times are upper bounds. Sizes do not depend on load.

## Results (MEASURED)

Compatibility: all 960 real signatures verify with leanMultisig's leanSig verifier, and every component aggregates. So leanMultisig `e2592df4` proves our `0x0017` signatures as they are on chain. Seal digest: `v06_proposer_seal_digest` (Extra v2 rebuilt with the sidecar QC signatures, then `keccak256(digest || epochProofHash)` from `pqV06SealProofBlock`).

| Run | Rate | Components per chunk | Prove | Proof bytes | Verify | Peak RSS |
|---|---|---|---|---|---|---|
| 1 QC, 13 signers (one message, one leaf) | 1/4 | 1 | 13.1 s (aggregate 3.6 s, merge 9.6 s) | 236,530 | 89 ms | 2.2 GiB |
| 2 blocks, 22 signatures (4 components) | 1/2 | 4 | 33.1 s | 394,899 | 191 ms | 8.8 GiB |
| 8 blocks, 84 signatures (16 components) | 1/2 | 8 | 105.7 s | 829,364 (2 chunks) | 228 ms | 15.6 GiB |
| 8 blocks, 84 signatures | 1/4 | 16 | 106.2 s | 301,059 (1 chunk) | 112 ms | 17.3 GiB |
| 8 blocks, 84 signatures | 1/4 | 8 | 137.6 s | 571,315 (2 chunks) | 151 ms | 10.1 GiB |
| full epoch 360, 960 signatures | 1/2 | 16 | merge failed: `TooBigTable` (`extension_op`, 2^21 rows, limit 2^20) | - | - | - |
| full epoch 360, 960 signatures | 1/4 | 16 | 2,306 s (aggregate 363 s, merge 1,943 s) | 3,558,750 (12 chunks of 257 to 301 KB) | 1,073 ms | 17.6 GiB |

Native leanSig verification of the same 960 signatures: 0.42 s (single thread).

Negative checks, every run: a flipped proof byte and a changed message are rejected. Tests (`cargo test --release --features pq-devnet`): two real blocks verify natively and a flipped signature does not; a leaf off the leaf rule is refused; the proof round trip passes and a tampered proof, another message, another leaf, a missing signer key and an empty proof are rejected.

## What the figures say

1. **Per-block statement does not fit one proof at this pin.** One multi-message proof holds at most 16 (message, leaf) components and cannot be merged again. An epoch of L blocks has 2L components (seal + QC), so 90 blocks need 12 chunks of about 300 KB at rate 1/4: 3.56 MB, 6.8 times the 512 KiB cap. At rate 1/2 a 16-component merge overflows a prover table.
2. **Prove time is far above the epoch time** for the per-block statement: 2,306 s on 8 busy threads against 180 s (90 blocks at 2 s). The merges are 84% of it; each block has its own message, so nothing is shared.
3. **One message signed by the whole roster fits well**: 13 signatures at one (message, leaf) prove in 13 s into 236 KB and verify in 89 ms. upstream reports about 863 signatures/s and 243 KiB at rate 1/4 for 1,400 signatures on one message (ESTIMATE for 108 signers: under 300 KiB, a few seconds).

Consequence for the design issue: either the epoch statement is proven over one message per epoch (the v0.6 epoch attestation, leaf type 3, which already binds `public_inputs_hash`: headers root, signer bitmaps and keys root), or the per-block statement waits for multi-into-multi recursion (upstream or the Plonky3 AIR fallback) or a larger cap.

## Not done

- No quiet-host run: repeat on an idle full-node-class machine before any figure is used as a target.
- L = 900 not run.
- Verifier-only build size and cold start not measured.

## v1: epoch attestation proof and C ABI verifier (MEASURED, 28 Dec 2026, late evening)

Data: chain 5151 epoch 422, last block `0xdc3eb6503f9a694de4834bbd7bb363a4edb0aa933bbd8cf581b4d25dac8f71c2`. The committed
interim quorum attestation holds 9 real epoch attestations (threshold 9). It was read over the public JSON-RPC. The headers
root was checked against the epoch's 90 headers, and the signed digest was recomputed from them
(`export_attestation.py`). All 9 signatures verify natively against that digest.

| Host | Prove | Proof bytes | Verify (C ABI path) | Peak RSS |
|---|---|---|---|---|
| shared build host, 8 threads, load average 63 | 2.26 s | 213,305 | 61.6 ms | 1.0 GiB |
| batch build host (Xeon E-2276G), 8 threads, load average 42, 3 runs | 8.55 to 9.14 s | 213,305 | 108 to 136 ms | 1.0 GiB |

Rate 1/4, proven regime. Neither host was quiet; a quiet full-node-class host is still open.

C ABI: `include/leansig_epoch_verifier.h`, one call `leansig_epoch_attestation_verify(proof, proof_len, message, leaf, keys,
n_keys)`. It returns 0 (valid), -1 (bad input) or -2 (rejected). Vectors: `testdata/vectors-epoch422.json` has 1 valid case and 8
negative cases (flipped byte, truncated, empty, other message, other leaf, missing signer key, repeated key, extra
non-signer key). Each case is the valid proof with one edit, so every client can replay it.
