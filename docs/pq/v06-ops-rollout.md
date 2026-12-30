# White Paper v0.6 Operational Rollout & Ecosystem Readiness

> **Status:** Planning, arithmetic overhead model, decision options, and external verifier inventory for the white paper v0.6 Operational Considerations companion.
> **Activation rule:** This document schedules neither P1 (hybrid stage) nor P2 (ECDSA freeze), and does not activate any stake threshold in live chain configurations without an explicit owner decision.

## 1. P1 Hybrid-Stage Overhead Model (Before P1)

During P1, blocks and consensus messages carry both ECDSA (65 B) and post-quantum signatures. The table below is generated from the deterministic `HybridOverheadModel` in `crates/xone-consensus/src/v2/pq_rollout.rs` (108 masternodes, 73-signature quorum, 2 s rounds, 600 B base header, 128 B vote metadata, 64 B sidecar framing). **These are arithmetic model figures, not yet a live multi-node v0.6 sidecar measurement.**

| Configuration | PQ Sig (B) | Hybrid Seal (B) | Sidecar (1 seal + 73 QC, B) | Inbound Vote Gossip (kB/s) | Epoch Consensus (MB) | Daily Consensus (GB) |
|---|---:|---:|---:|---:|---:|---:|
| ECDSA baseline (P0) | 0 | 65 | 4,874 | 10 | 4.93 | 0.237 |
| P1 ECDSA + 160-bit leanXMSS (`0x0016`) | 2,264 | 2,329 | 172,410 | 132 | 155.71 | 7.474 |
| P1 ECDSA + v0.6 XMSS (~3,000 B) | 3,000 | 3,065 | 226,874 | 172 | 204.73 | 9.827 |
| P1 ECDSA + ML-DSA-65 (`0x0002`) | 3,309 | 3,374 | 249,740 | 189 | 225.31 | 10.815 |

Sidecar retention (`K = 10` epochs, ~5 hours) caps live sidecar disk storage at roughly 2.05 GB (v0.6 XMSS) to 2.25 GB (ML-DSA-65) before pruning to epoch proofs.

**Remaining measurement gate before P1:** Run a multi-node devnet with the v0.6 sidecar enabled on x86 masternode hardware and network-attached storage, recording raw inbound/outbound bandwidth, sidecar fetch latency, `fsync` leaf-log latency, and QC verification CPU.

## 2. Registration Threshold Not Met (<90% Stake Before P1)

White paper v0.6 proposes >=90% of stake registered before P1. The codebase provides a parameterized evaluator (`evaluate_registration_readiness`) but **does not hardcode 90% on any live chain** until the owner picks a fallback policy:

| Option | Behaviour if <90% Registered at Target P1 Epoch | Trade-offs |
|---|---|---|
| **Option A: Defer P1 (`FallbackPolicy::DeferP1`)** | Stay in P0 (ECDSA-only); re-evaluate at each subsequent epoch switch and publish operator reminders. | Zero liveness risk and zero validator eviction; delays hybrid protection until registration catches up. |
| **Option B: Start with Registered Stake Only (`ProceedWithRegisteredOnly`)** | Enter P1 if at least `min_quorum_validators` (e.g. 73 of 108) are registered; unregistered validators are excluded from the active set without slashing until they register. | Hits the P1 schedule; shrinks active committee diversity if 10–30% of validators lag. |
| **Option C: Grace Window + Mandatory Cutover** | Defer P1 for a fixed grace window (measured in days/epochs) with direct operator outreach, hardware checks, and runbooks, then apply Option A or Option B. | Balances operator onboarding time against an unbounded P1 delay. |

## 3. P2 ECDSA Freeze Trigger & Threat Assessment Governance (Before P2)

No P2 freeze block or date is scheduled. Before P2 can be scheduled, the owner records:

1. **Threat-assessment owner:** Named security/protocol working group responsible for reviewing cryptanalytic progress on secp256k1 / ECDSA and post-quantum consensus schemes (NIST IR 8547 and external cryptanalysis advisories).
2. **Review cadence:** Fixed periodic review (every 90 days) plus ad-hoc emergency review on any credible break of elliptic-curve discrete logarithm assumptions.
3. **Freeze prerequisites:** (a) P1 hybrid stage stable on mainnet, (b) wallet and owner-key migration path live (including EIP-8141 Type `0x06` / Exit Path 2), (c) external verifier migration complete, and (d) minimum operator notice window (e.g., 30 days) before activation block.
4. **Decision authority:** Activation block set only by explicit owner approval and published in the chainspec fork table.

## 4. Light Clients, Bridges, and Subnet Checkpoints Inventory (Before P1)

Every external component that verifies XDPoS V2 headers or QCs via `ecrecover` must migrate before P1 removes inline ECDSA finality assumptions. See `spec/consensus/pq-v06-external-verification.md` for the verification flow.

| Component | Current Verification Path | Required Change Before P1 / P2 |
|---|---|---|
| **XDC Subnet Checkpoint Contracts (`XDC-CSC`: `HeaderReader.sol`, `ReverseHeaderReader.sol`)** | Recovers ECDSA signers directly from inline V2 QC signatures via `ecrecover`. | Switch to verifying PQ QC signatures against `PQRegistry.pqKeysRoot[epoch]` (authenticated via `eth_getProof` on `pqKeysRoot[epoch]`) via `0x0101`, or verify recursive epoch STARK proofs once available. |
| **Cross-chain Bridges** | Tracks epoch-switch `Validators` list and verifies 73/108 ECDSA QC signatures on headers. | Fetch `eth_getPqKeysRoot(epoch)` + `eth_getProof` storage proof for `PQRegistry` slot `mapping_u64_slot(epoch, SLOT_PQ_KEYS_ROOT)`, verify 73 distinct active PQ keys via `verify_external_checkpoint_keys`, and verify PQ QC signatures or epoch proofs. |
| **External Light Clients** | Verifies header chain and inline QC signatures. | Consume v0.6 sidecar (`SigsRoot` / `EpochProofHash`) for recent `K = 10` epochs and epoch STARK proofs for historical sync; use `eth_getProof` for active PQ key sets. |
| **Explorers, Indexers, Monitoring** | Parses inline V2 header fields and `XDPoS_*` RPC outputs. | Follow `docs/rpc/pq-v05-migration.md` for additive PQ fields, sidecar availability metrics, and registration readiness status. |
