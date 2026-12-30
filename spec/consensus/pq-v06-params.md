# XDPoS PQ Consensus v0.6 — Scheme Parameter Profile & Comparison Spec

> **Status:** Draft comparison and versioned v0.6 lab profile alongside v0.5.
> **Normative alignment:** See `spec/consensus/pq-v06-normative-alignment.md` for the pinned
> leaf-0 rule, the canonical `chain_id`-bound domain tag, the Section 6.3 rotation position, and
> the registry and wire-format alignment.
> **All differences from the paper:** one page, with reasons and status, in `docs/pq/chain-5150-vs-wp-v06.md`.
> **Activation rule:** Nothing here alters existing scheme ids (`0x0002`, `0x0006`, `0x0016`) or activates on any live network (mainnet 50, Apothem 51, QNet 5051 or chain 5150) without an explicit owner fork-block decision. `0x0017` activates only through a chain's `pqLeanSigV06Block` row.

## 1. White Paper v0.6 vs xOneRS Parameter Comparison

| Parameter | White Paper v0.6 (Sections 2.3, 5.5, Appendix B) | Current xOneRS (v0.5 / devnet) | Source Location | Difference Class |
|---|---|---|---|---|
| Hash function | Poseidon1 over KoalaBear (`p = 2^31 - 2^24 + 1`), as leanSig `c08a3bae` (`SIGAbortingTargetSumLifetime32Dim46Base8`); the paper text says Poseidon2, which upstream does not use for this instance | Keccak-256 (`0x0006`, `0x0016`); ML-DSA-65 (`0x0002`) on hybrid devnet votes | `crates/xone-evm/src/pq_leanxmss_160.rs`, `crates/xone-primitives/src/pq_scheme.rs` | **Scheme difference** |
| Winternitz encoding | leanSig aborting target-sum encoding: base 8, dimension 46, target sum 200, `Z = 8`, `Q = 127` | Base 4 (`w = 4`), 80 chains (`v = 80`), target sum 160 | `crates/xone-evm/src/pq_leanxmss_160.rs` | **Scheme difference** |
| Tree height (`LOG_LIFETIME`) | `2^32` (`LOG_LIFETIME = 32`, ~90 years at 2 s rounds) | `2^32` (`LOG_LIFETIME = 32`) on `0x0016` | `crates/xone-evm/src/pq_leanxmss_160.rs`, `crates/xone-pq-profile/src/lib.rs` | Match |
| Leaves per round | 3 (`seal`, `vote`, `timeout`) | 4 for `0x0017` (`seal`, `vote`, `timeout`, epoch attestation): stride 4 | `crates/xone-pq-profile/src/v06.rs` (`V06_LEAVES_PER_ROUND = 4`), `crates/xone-evm/src/pq_leansig.rs` (`LEAVES_PER_ROUND = 4`) | **Stride difference** (the v0.5 profile keeps stride 3) |
| Leaf slot order | `0 = seal, 1 = vote, 2 = timeout` | `0x0017`: `0 = seal, 1 = vote, 2 = timeout, 3 = epoch attestation`; v0.5 profile: `0 = vote, 1 = timeout, 2 = seal` | `crates/xone-pq-profile/src/v06.rs`, `crates/xone-evm/src/pq_leansig.rs` | Match for `0x0017` (plus slot 3) |
| Leaf 0 offset | Literal formula `(round - activationRound) * 3 + msgType` (no `+1`) | `1 + 4 * (round - activation_round) + msg_type` (leaf 0 reserved for PoP; slot 3 = epoch attestation) | `crates/xone-pq-profile/src/msg.rs`, `spec/consensus/pq-v05-params.md` | **Offset difference** |
| Domain tag | `"XDPoS-PQ-consensus/v1" + msgType + hash` (omits chain ID) | Typed intent preimage binds `chain_id`, `genesis`, `fork_id`, `profile_id` | `crates/xone-pq-profile/src/msg.rs` | **Domain-separation difference** |
| Keys per candidate | `<= 2` (proposed) | Active + staged rotation key | `crates/xone-consensus/src/v2/pq_registry_a1.rs` | Compatible |

## 2. Versioned v0.6 Lab Profile (`xone_pq_profile::v06`)

- Scheme id: `0x0017` (`V06_PROVISIONAL_SCHEME_ID`); owner decision 24 Dec 2026, option A (section 4).
- Leaf rule (`V06LeafRule`): normative rule `leaf = 1 + (round - activation_round) * 4 + msg_type` (stride 4; `msg_type`: `0 = seal, 1 = vote, 2 = timeout`; slot `3` is the epoch attestation, reached through `leaf_for_slot`), reserving leaf `0` for proof of possession. This is the same formula as section 6 (`1 + 4 x (round - r0) + type`). Earlier revisions of this section and of `pq-v06-normative-alignment.md` section 1 wrote stride 3; the code has used stride 4 since the epoch-attestation slot was added, and the text now follows the code. `with_pop_leaf_zero` is the only constructor, with checked arithmetic, exact inverse `round_and_msg_type`, and `check_consensus_leaf`, which rejects leaf `0`.
- Shared known-answer vectors: `spec/pq/vectors/leaf_rule_v06.tsv` (37 rows covering activation round, slot overflow, `BeforeOrigin`, `PastLastLeaf`, and `u64` overflow). The `expected_pop_reserved` column is normative.
- Domain preimage helpers: `domain_preimage_with_chain_id` is canonical (adds big-endian 8-byte `chain_id` for cross-chain replay protection); `domain_preimage_literal` (paper Appendix B, no `chain_id`) is kept only for comparison.
- Winternitz base-8 / dimension-46 digit encoder and bounds validator: `encode_base8_digits` and `validate_base8_digits`.

## 3. leanSig Backend (pinned, unaudited, devnet only)

leanSig is pinned at `c08a3bae` in `crates/xone-evm` behind feature `pq-devnet` (`Cargo.toml` dependency `leansig`); its
Plonky3 git dependencies are held in `Cargo.lock` at `369449ef`, the revision leanSig's own `Cargo.lock` pins.
`deny.toml` allows the two git sources and clarifies leanSig's license (Apache-2.0, `LICENSE` by hash).

**leanSig is unaudited.** Upstream says it "is not audited and is not meant to be used in production". It is linked only
in `pq-devnet` builds, never in a release build (`ci/check-release-tree.sh` lists `leansig` and `pq-devnet`), and the
scheme is inert until a chain sets its own fork row.

1. The verifier is `xone_evm::pq_leansig` (xOne wire of section 5 of the plan: 52-byte key, 2,540-byte signature
   `leaf_le4 || SSZ`, 32-byte message).
2. Known-answer vectors: `crates/xone-evm/tests/vectors/leansig_0017.json`, made by upstream leanSig
   (`labs/pq/leansig-vectors`, same pin) and verified by leanSpec `657c740f` `PROD_CONFIG`
   (`labs/pq/leansig-vectors/leanspec_check.py`). Test: `crates/xone-evm/tests/pq_leansig_0017.rs`.
3. This lab crate cannot enable `pq-devnet` (the two features are never on together), so `V06_PROFILE.backend_vendored`
   stays `false` here and `verify_v06_placeholder` still refuses; it never substitutes Keccak-256 or SHA-256.
4. Verify time, ESTIMATE on a loaded build host (load 40 to 60): 515 to 730 us against 47 to 123 us for ECRECOVER in
   the same run (`verify_timing`, ignored test). That is 18,000 to 44,000 gas by the `0x0101` rule, far above the 5,000
   floor. A quiet-host measurement is due before any fork row gets a height.

## 4. Owner Decisions Required Before Registration

1. **Scheme adoption:** decided 24 Dec 2026, option A: Poseidon1-KoalaBear (`base = 8, dim = 46, LOG_LIFETIME = 32`, leanSig `c08a3bae` (`SIGAbortingTargetSumLifetime32Dim46Base8`)) is `0x0017`, beside `0x0016`. The wire is section 5.
2. **Leaf 0 reservation:** Pinned in code to leaf `0` for proof of possession (`+1` offset, matching v0.5); see `spec/consensus/pq-v06-normative-alignment.md` section 1. The owner approved the matching paper edit on 26 Dec 2026 (`docs/pq/chain-5150-vs-wp-v06.md`).
3. **Chain ID in domain tag:** Pinned in code to the `chain_id`-bound preimage `domain_preimage_with_chain_id`, so keys cannot be replayed across mainnet, Apothem, and devnets; see `spec/consensus/pq-v06-normative-alignment.md` section 2.

## 5. Wire of `0x0017` (WP v0.6, pinned)

| Item | Pinned value |
|---|---|
| Public key | 52 bytes, leanSig SSZ: `root[8 x u32 LE] || parameter[5 x u32 LE]` |
| Signature | 2,540 bytes: `leaf_le4 || leanSig_SSZ_signature` (2,536 bytes, leanSpec `SIGNATURE_LENGTH_BYTES`; SSZ offsets 36, 1,064, 4) |
| Message | 32 bytes; consensus: `keccak256("XDPoS-PQ-consensus/v1" || chain_id_be8 || msgType || hash_32)` |
| Leaf | `0` proof of possession; consensus `1 + 4 x (round - activationRound) + msgType` (`seal 0, vote 1, timeout 2, epoch attestation 3`; the attestation signs at the round of its epoch's last block) |
| `0x0101` | from `pqLeanSigV06Block` only; base gas 50,000 placeholder plus 6 per message word until a quiet-host measurement |
| `PQRegistry` | at `pqLeanSigV06Block` the runtime is replaced in place by `PQRegistry.leansig.bin-runtime`, whose `_checkPopLeaf` covers `0x0017` |

The paper text says "Poseidon2"; this repository and the paper alignment use **Poseidon1** at leanSig `c08a3bae`
(see `docs/pq/algorithm-ids.md`, last section).

## 6. leanSig consensus switch (`pqLeanSigConsensusBlock`, devnet only)

Activation rule 2 (27 Dec 2026; rule 1 switched seals by block number and is withdrawn, section 6.1).

`pqLeanSigConsensusBlock` is a row, a multiple of the epoch length. It does not switch at that block.
Epochs switch by round, so the block at the row is usually inside an epoch. The rule follows the epoch:

- **Activation switch block.** The first epoch-switch block of the chain whose number is at or above
  the row. leanSig applies from that block.
- **Which items are leanSig.** A signed item is leanSig if and only if the epoch-switch block of its
  epoch is at or above the row. Then it is a bare 2,540-byte `0x0017` signature of the signer's key in
  that epoch's `PQRegistry` snapshot, and nothing else counts. An item of an earlier epoch keeps its
  rules, whatever its block number.

  | Item | Its epoch | Test |
  |---|---|---|
  | Seal (header and v0.6 sidecar `seal_sig`) | the block's own: the block itself when it is an epoch-switch block, else its parent's | switch block number >= row |
  | Vote, QC (header, SyncInfo, sidecar `qc_sigs`) | the epoch of the voted block, named by the QC gap number | `gap + gap_length >= row` |
  | Timeout, TC (SyncInfo) | the epoch named by the timeout's gap number: in a round that opens an epoch, the gap of the next block (`head + 1`), else the gap of the head's epoch | `gap + gap_length >= row` |
  | Epoch attestation (type 3) | the attested epoch; the scheme id of each signer's key in its key set | key scheme is `0x0017` |

  The row is a multiple of the epoch length, so `gap + gap_length >= row` and `switch block >= row`
  are the same test (`gap = switch - switch % epoch - gap_length`). No block number is tested.
- **r0.** `r0 = round of the quorum certificate in the activation switch block + 1`: the round of its
  parent plus one. This is the switch block's own round when no round timed out before it. Every
  switch block proposed on that parent names the same r0, in any round, so a proposal that gets no
  quorum certificate and is replaced does not move r0. A node reads r0 from that one header.
  Why r0 is not the switch block's own round (decided 27 Dec 2026):
  1. A switch block proposed in round `r` that gets no quorum certificate is replaced by one in a
     later round `r'` on the same parent. With r0 the block's own round, r0 moves from `r` to `r'`
     and the leaves start at 1 again: the vote of round `r` and the vote of round `r'` share leaf 2.
     That is a one-time leaf used twice, or, with the leaf high-water mark, every signer refused
     at every new proposal.
  2. A round that opens the epoch and times out comes before the switch block. With r0 the block's
     own round that round is below r0 and has no leaf, so its timeout certificate cannot form.
  The parent's round plus one is fixed before the switch block exists and is the same for every
  switch block on that parent.
- Leaf: `1 + 4 x (round - r0) + type` (seal 0, vote 1, timeout 2, epoch attestation 3). A round
  below r0 has no leaf.
- **Record.** A node records `(number, hash, r0)` of the activation switch block, synced, when that
  block joins its canonical chain (`<datadir>/xone/pq-keys/leansig-origin.json`). It drops the record
  on a reorg below that block. A record whose block is above the tip or has another canonical hash is
  dropped at start. With no record and no usable header, every leanSig item is refused (fail closed).
- **Rounds that open the activation epoch.** Before the activation switch block exists, a round can
  time out (its leader is down). Those timeouts are of the new epoch (gap of `head + 1`), so they are
  leanSig. A node with no record, whose headers from the row to its tip hold no epoch switch and
  whose next block is at or above the row, uses `r0 = round of its tip + 1`. It does not record this
  value. The switch block built on that tip names the same r0. So the timeout certificate forms and
  the next leader proposes the switch block.
- **Sync past the switch.** A node that starts above the activation switch block reads the headers
  from the row on (the block is below `row + epoch`), takes the first epoch-switch header and records
  it. A snap sync holds the headers from the row for this (`Rule::LeanSigOrigin`). A node that does
  not hold them leaves r0 unset.
- **SyncInfo.** Its QC and TC are checked by the two rows above, with the node's r0. A node that has
  no r0 yet refuses them and gets the blocks by sync.
- **One leaf, one message.** r0 changes only when the parent of the activation switch block changes
  (a reorg below that block). After such a reorg a signer can reach a leaf it used under the old r0.
  The signer's persisted leaf high-water mark refuses it: the signer skips rounds until its leaves
  pass the mark. Known limit: if the block at `row - 1` is the last block of an epoch by round, gets
  no quorum certificate and is replaced, signers that already timed out the opening round hold
  leaves the next activation reuses, and they skip its first rounds.

### 6.1 Rule versions

| Rule | Seals are leanSig | r0 | Status |
|---|---|---|---|
| 1 | by block number, from the row | round of the block at the row | withdrawn: on a chain whose epochs drift from the block numbers (chain 5150, epoch 842 switched at block 75,763), the blocks from the row to the next epoch switch had no usable key |
| 2 | by the epoch-switch block of the block's epoch | QC round of the activation switch block + 1 | current |

A build of rule 1 and a build of rule 2 must not run one chain across the row. xOneRS records the
rule in the datadir schedule: row `xone.pq_leansig_leaf_rule` = `4/epoch-switch/qc-round+1` (stride,
activation, origin), from the block of the consensus row, schedule version 33. A datadir of an older
version that is at or past the row is refused, and a datadir that recorded another value is a
schedule change. The RPC schedule reports `pqLeanSigConsensusRule: 2`. Vectors:
`spec/pq/vectors/leansig_consensus_v06.json` (`activation`), `spec/pq/vectors/leaf_rule_v06.tsv`.

`pqLeanSigConsensusRule` names the activation rule of this table (1 withdrawn, 2 current). It is
not the leaf stride: rule 2 uses stride 4, `leaf = 1 + 4 x (round - r0) + type`, the same formula
as `V06LeafRule` in section 2. Stride 3 remains only in the v0.5 profile (`crates/xone-pq-profile/src/msg.rs`).

### 6.2 Messages, keys, rotation

- Message (seal, vote, timeout and their certificates and sidecar items): `keccak256("XDPoS-PQ-consensus/v1"
  || chain_id_be8 || type || hash)`, `hash` the digest the earlier families sign (seal: the digest the
  proposer signs; vote: `vote_digest`; timeout: `timeout_digest`). Round: seal = block round, vote and
  QC = proposed block round, timeout and TC = timeout round.
- Known signer: where the signer is known, exactly one key is tried. A seal is checked against the
  key of the header's coinbase (which must also be the round's leader); a seal that key does not
  verify, or a coinbase with no key, is refused. A v0.6 sidecar item is checked only against the
  expected signer's key (coinbase; bitmap-slot masternode), and an epoch attestation against its
  candidate's, with no ECDSA half.
- Fallback scan: a vote, timeout, QC or TC signature names no signer on the V2 wire, so its signer
  is the unique snapshot key that verifies it. A wrong key fails at the message encoding (its
  parameter differs), so the scan costs about one full verify.
- Shared verifier: `crates/leansig-signer` exports `leansig_verify(pk, leaf, msg, sig)` (1 valid at
  exactly that leaf, 0 invalid, -1 null). Clients whose own verifier is too slow for a 2 s block
  verify through it and keep their own behind a flag for cross-checks.
- Epoch attestation: the 32-byte Option B attestation digest itself, at leaf
  `1 + 4 x (round_last - r0) + 3`, `round_last` the round of the epoch's last block. The attestation
  pool accepts only that leaf; an epoch proof checks `leaf % 4 == 0` and `leaf >= 4`.
- Signing: record first (synced), then sign. One leaf never signs two messages: a second timeout
  digest in a signed round is refused in a leanSig epoch, and an attestation keeps its own
  (epoch, digest) record.
- Key: `<prefix>-leansig.json` beside the ML-DSA role keys (`xone pq leansig-rotate`), secret
  `seed || first_leaf_be4 || last_leaf_be4`. Building the key hashes its whole leaf range at every
  start. Other clients sign through `crates/leansig-signer` (C ABI); see the shared verifier above.
- Rotation: `rotateCandidatePQ` (self-rotation, nonce not bumped) takes effect at `targetEpoch()` of
  the including block. For signing, a `0x0017` key in an ML-DSA epoch counts as empty, so every
  validator's rotation must take effect exactly at registry epoch `row / epoch_length`, the index of
  the activation switch block (that block is at or above the row and below `row + epoch_length`).
  Membership does not change (section 6.3).

### 6.3 Masternode set when a key of the other scheme takes effect (early rotation)

Decided 27 Dec 2026. Lab run 3 (chain 5058) split at switch block 2048: one masternode's `0x0017` key
took effect one epoch before the row. One client family sealed the block with all 9 masternodes,
and the other refused it with `ValidatorsNotLegit`.

**Rule: masternode-set membership never depends on the scheme of a masternode's registered
post-quantum key.**

1. The masternode set of an epoch switch is computed as before: candidates, stake, order,
   penalties, and the v0.5 Deadline 1 rule (a candidate with no effective key, or a revoked key,
   leaves). An effective key of any scheme counts as a key. A masternode whose effective key is
   `0x0017` in an ML-DSA-65 epoch, or `0x0002` in a leanSig epoch, stays in the set.
2. The epoch's signing scheme alone decides which key verifies a seal, vote, timeout or sidecar
   item: `0x0017` from the first epoch switch at or after `pqLeanSigConsensusBlock`, else the chain
   pair (G1 rule). A key of the other scheme counts as empty for signing. Its holder cannot produce
   a valid signature and is treated like an offline masternode: it misses its turns, and the normal
   penalty rules apply. It is never removed from the set because of its key scheme.
3. Effective epoch: a rotation included while `PQRegistry.targetEpoch()` = E gets activation
   epoch E (lab-verified in run 3).

Reasons: membership stays a function of stake and candidacy only (no new consensus input); the
abort path (re-rotate to ML-DSA-65 after a failed switch) works the same way in both directions;
the reference client family already behaves this way. Operations still time every rotation to take
effect exactly at the switch epoch, because a member that cannot sign costs liveness.

xOneRS: the switch reads `v2::hybrid::member_keys` (candidate keys of any scheme) for membership,
and `registry_keys` (keys of the epoch scheme only) for signatures. Shared vectors:
`spec/pq/vectors/early_rotation_v06.json` (format `xone-pq-early-rotation-vectors/1`; runner
`crates/xone-consensus/tests/pq_v05_deadline1.rs`).

## 7. Scheme `0x0018`: the paper's parameters as written (devnet only)

`0x0017` uses upstream leanSig `c08a3bae`, which is **Poseidon1**. The paper names
Poseidon2. `0x0018` is the same leanSig instance over Poseidon2 (leanSig `f4773484`, the last
Poseidon2 commit; parameters from `a7bf5a31`) with the paper leaf rule. Both ids stay; `0x0017` is
unchanged.

| | `0x0017` | `0x0018` |
|---|---|---|
| Permutation | Poseidon1 KoalaBear | Poseidon2 KoalaBear |
| Sponge, chain input | replacement, capacity first; `hash, parameter, tweak` | additive, capacity last; `parameter, tweak, hash` |
| Encoding, lifetime, sizes | base 8, dim 46, T 200, 2^32; 52 B / 2,540 B | same |
| Leaf | `1 + 4 (round - r0) + type` (type 3 = epoch attestation) | `3 (round - r0) + type`; leaf 0 is never a consensus leaf |
| Proof of possession | leaf 0 | leaf 0 |
| Row | `pqLeanSigV06Block` | `pqLeanSigP2Block` (needs `pqLeanSigV06Block` at or before it) |

Literal-reading notes:
- The paper rule has no proof-of-possession leaf, and `PQRegistry` takes the proof at leaf 0. Leaf 0
  is also the seal leaf of round `activationRound`. The proof stays at leaf 0, so that seal has no
  leaf: a key never seals at its activation round.
- The paper rule has no epoch-attestation slot, so `0x0018` has none.
- The signed 32-byte message is the `0x0017` one (`keccak256` of the domain, the chain id, the type
  and the hash); the paper does not fix the digest.

`pqLeanSigP2Block` enables `0x0018` on `0x0101` and in `PQRegistry`. It opens the window in which
each seat registers its `0x0018` key.

### 7.1 Consensus switch `pqLeanSigP2ConsensusBlock` (devnet only)

- **Row.** `pqLeanSigP2ConsensusBlock`: a multiple of the epoch length, with `pqLeanSigP2Block` and
  `pqLeanSigConsensusBlock` at or before it. Chain ids 50 and 51 refuse it. `Never` on every built-in
  network. The datadir schedule records it (`xone.pq_leansig_p2_consensus_block`, version 35).
- **Which items are `0x0018`.** The activation rule 2 of section 6, applied to this row: an item is
  `0x0018` if and only if the epoch-switch block of its epoch is at or above the row. Every other
  leanSig item stays `0x0017`. Votes, timeouts, QCs and TCs read the epoch from their gap; a seal reads
  it from its block's epoch-switch block.
- **r0'.** The QC round of the first epoch-switch block at or above the row, plus one. A node records
  it like r0 (`<datadir>/xone/pq-keys/leansig-p2-origin.json`), drops it on a reorg below that block,
  and reads it from the headers after a sync. r0 of `0x0017` is kept beside it, unchanged.
- **Leaf.** `(round - r0') * 3 + type`; leaf 0 is never a consensus leaf.
- **Keys.** An epoch counts only the registered key of its own scheme (`Family::LeanSigP2` reads
  scheme `0x0018` from the epoch's `PQRegistry` snapshot). A seat registers its `0x0018` key in the
  rotation window, as its backup key (`registerBackupCandidatePQ`) or by rotation, so that the key
  is effective at the switch epoch. Membership does not change (section 6.3).
- **Signer.** The node loads `<prefix>-leansig.json` (`0x0017`) and `<prefix>-leansig-p2.json`
  (`0x0018`) and holds both. The epoch's scheme picks the key. The two keys keep separate leaf marks.
- **Epoch attestation.** The paper rule has no attestation slot. A `0x0018` key signs no Option B
  attestation, and a `0x0018` epoch has none.
- **Lab.** `xone network init --pq-v06-native --devnet --leansig-p2-switch <block>` makes a network
  whose seats hold both keys from genesis (`0x0018` as the backup key) and switch at that row.

Vectors: `spec/pq/vectors/leansig_p2_v06.json` (seed to key, signatures at raw and consensus leaves,
negative forms, leaf-rule rows), made by upstream code only (`labs/pq/leansig-p2-vectors`).
