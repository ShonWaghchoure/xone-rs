# XDPoS PQ Consensus v0.6 — External Verification Spec (Light Clients, Bridges, Subnets)

> **Status:** Draft verification specification for components outside the consensus client.
> **Scope:** Verifying XDPoS PQ checkpoints using `PQRegistry.pqKeysRoot[epoch]`, `eth_getProof`, sidecar QCs, and epoch proofs.

## 1. Anchoring Active PQ Keys with `eth_getProof`

At every PQ-active epoch switch, the execution layer commits the 128-leaf Keccak-256 Merkle root of active masternode PQ keys to `PQRegistry` (`0x000000000000000000000000000000000000009b`), storage mapping `pqKeysRoot[epoch]` at base slot `SLOT_PQ_KEYS_ROOT` (`7`).

An external verifier (light client, bridge relayer, or subnet checkpoint contract) obtains and verifies the epoch's active key set without trusting an RPC node:

1. Derive the storage key: `slot = keccak256(abi.encode(uint256(epoch), uint256(7)))` (`pq_keys_root_storage_slot(epoch)`).
2. Call `eth_getProof(0x...009b, [slot], blockTag)` (and optionally `eth_getPqKeysRoot(epoch)` for convenience).
3. Verify the Ethereum MPT account proof and storage proof against the trusted header's `stateRoot` to obtain the authenticated `epoch_keys_root`.
4. For each QC signer in the checkpoint (at least `quorum_required`, e.g. 73 of 108):
   - Verify that candidate addresses are strictly distinct (no duplicate counting).
   - Verify the 7-level Keccak-256 Merkle inclusion proof of `(candidate, scheme_id, active_pk)` against `epoch_keys_root` (`verify_external_checkpoint_keys`).
   - Verify the signer's post-quantum signature over the round's consensus message (or verify the epoch STARK proof covering the epoch).

## 2. Verification Modes by Age

- **Within sidecar retention window (`K = 10` epochs, ~5 h):** Verify header + sidecar QC signatures against the `eth_getProof`-authenticated `epoch_keys_root`.
- **Beyond sidecar retention window (`> K` epochs):** Verify the recursive epoch STARK proof committed in `EpochProofHash` once epoch proofs are enabled.

## 3. Fail-Closed Rules

External verifiers MUST reject a checkpoint if:
- `epoch_keys_root` is zero;
- any candidate appears more than once in the QC signer set;
- any signer's Merkle inclusion proof fails against `epoch_keys_root`; or
- the number of verified distinct signers is below `quorum_required`.

## 4. Library Entry Point

`xone_net::pq_sidecar::verify_extra_v3_sidecar` (feature `pq-devnet`) is the check block import
applies to an Extra v3 header, with no node state. The caller passes the header, its decoded
`ExtraFieldsV3` and `ConsensusSidecarPayload`, the chain spec, the masternode list of the epoch
switch of the QC's block (bitmap slot `i` is entry `i`), and two signature checks: one QC vote of
a slot's masternode over the vote digest of `(proposed_block_info, gap_number)`, and the proposer
seal of `header.coinbase` over `v06_proposer_seal_digest`. With `xone-consensus`, these are
`v2::hybrid::sidecar_qc_signer_ok` and `sidecar_seal_signer_ok` over registry keys authenticated
as in section 1.

It refuses, in this order: an `ExtraFieldsV3` that does not match `header.extra_data`; a
sidecar whose block hash, signer count, `SigsRoot` or `Validator` seal hash does not match the
header (Stage P1 commitments when the sidecar carries ECDSA halves);
a set bit with no masternode; a masternode counted twice; a QC signature that does not verify;
fewer distinct signers than `ceil(masternodes x certificate threshold of the QC's round)`, at
least 1; and a seal that does not verify. Linking the header to a trusted chain stays with the
caller.
