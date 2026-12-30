# WP v0.6 sign-off

This page records the end-to-end sign-off of the WP v0.6 post-quantum rules on the live devnets.
Chain 5051 is added when its mirror run is done.

## Chain 5150: leanSig 0x0017 consensus switch (G5), 28 Dec 2026

Result: **passed**. All 13 masternodes moved from ML-DSA-65 seals to leanSig 0x0017 at one epoch
switch, the chain did not stall, and no masternode was penalised by the switch.

### Builds

| Client | Build |
|---|---|
| xOneRS (7 nodes: 5 masternodes, 1 RPC, 1 full) | development build before 0.2.22, `--exec.backend revm`, `--chainspec.update` |
| go-ethereum | 5151 line bee03eb90 (contains 493931bb4) |
| XDPoSChain | strict build of the 935f25472 line |
| xOneTS | 17731c281 (contains 6059d6f and 2a84755), leansig-signer build of 28 Dec 2026 |
| xOnePy | a4bbcd3, leansig-signer build of 28 Dec 2026 |
| xOneGo (masternode and follower) | 5658f9b0 (contains 3fabcbc and 3b43ed1), `--chainspec.update` |
| xOneC | da2f0fb |
| xOneCZ | 142a2fb |
| xOneRattle | ae02772 |

Every masternode carries the leanSig key cache. The first start on these builds built the
2^20-leaf key once (2 to 5 minutes); later restarts loaded the cache in seconds.

### Schedule

| Item | Value |
|---|---|
| E (rotation target epoch) | 1381 |
| `pqLeanSigConsensusBlock` (row = 90·E) | 124,290 |
| Rotation window (targetEpoch() == E) | blocks 124,156 to 124,245 |
| Switch block A (first epoch switch at or above the row) | 124,359 |
| r0 | 124,920 |

### Steps and evidence

1. **Build round.** Each node was swapped on its own, after its own sealing turn, and the next one
   started only when it sealed again (or, if the epoch penalised it, when its head was at the tip).
   First-start key builds caused short penalties that cleared after five epochs, as the
   `limitPenaltyEpoch` rule says. The row round started at 13 of 13 active.
2. **Row round.** The row moved from 900,000 to 124,290 on all 17 nodes, one restart at a time.
   Every node read the row back as 124,290 with rule 2 (RPC `XDPoS_getPqSchedule`, the xOneRS
   datadir marker, or the client's start line). xOneGo moved its datadir marker with
   `--chainspec.update`; go-ethereum and XDPoSChain took the row through `init` of the stored config.
3. **Rotations.** Four funded frame lanes sent the 13 pre-signed `leansig-rotate` frames in the window.
   The registry then showed all 13 candidates with a pending key of scheme 23, activation epoch
   1381, and the staged key hash.
4. **Switch.** All nodes recorded the switch at block 124,359 with r0 124,920. From A, all 13
   masternodes sealed blocks (7 to 9 blocks each in the first 110 blocks). Epoch proofs for epochs
   1381 (the first leanSig epoch) and 1382 were committed. The epoch switches at A+90 and A+180 had
   no penalty and 13 active masternodes.
5. **Restart after the switch.** One xOneRS masternode was restarted after the switch. It loaded
   its cached key, read the row back, and sealed again 49 s later.

### Findings

- **The ML-DSA abort re-rotation did not take effect.** The sender's all-or-nothing guard fired at
  8 of 13 (the second frame on each lane took about 14 blocks to be included). The aborts were
  mined, but every candidate kept its pending leanSig key. The 5 missing rotations were then sent
  in parallel from five accounts, and all of them landed inside the window. Before the next live
  switch, the abort path needs a lab test that shows the abort replacing a pending leanSig key.
- **Frame inclusion is slow.** Each frame took about 9 to 15 blocks. With 4 lanes, 13 rotations
  need at least 4 frames on one lane, which is close to the 90-block window. Use one lane per
  rotation (13 or more lanes).
- **First start penalties.** A key build of 2 minutes or more misses enough turns in an epoch for a
  penalty (`minimumMinerBlockPerEpoch` 5). Build the cache before the round, or give each round
  time for the five-epoch release.
- **xOneGo follower marker.** A follower without `--chainspec.update` refuses a moved row. Every
  xOneGo unit needs the flag before a row round.
