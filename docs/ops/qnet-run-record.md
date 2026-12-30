# QNet 5051 run record

This page records observations of XDC QNet (chain 5051), an XDPoS devnet.
Update it at least once a week. Record changes to the masternode set, incidents,
key rotation and revocation tests under the matching genesis. All times are IST.
A sample from one RPC endpoint cannot establish uninterrupted operation.

## Current genesis, sampled 29 December 2026

Chain ID 5051 has been reused. Between 13:04 and 13:05 IST, [the public RPC](https://rpc.xone.sh/5051)
returned the [built-in block zero hash](../../crates/xone-chainspec/genesis/qnet-forks.json)
`0x49c4c4928a2cda5bb846c4e12b36f916812b5d81bc6247a75f8a7f5baebcb294`.
Block 0 was timestamped 23 December 2026 at 14:24:39 IST and block 1 at 14:26:15 IST.

The RPC's `XDPoS_getPqSchedule` and the [genesis configuration](../../crates/xone-chainspec/genesis/qnet.json)
agree on `pqConsensusBlock` (6,300) and `pqV06SidecarBlock` (16,200).
The following values come from `eth_getBlockByNumber` with full transactions disabled.

| Blocks sampled | First byte of `extraData` | `validator` bytes |
|---|---|---|
| 2,700 and 6,299 | `0x02` | 65 |
| 6,300 and 6,301 | `0x02` | 3,374 |
| 16,198 and 16,199 | `0x02` | 3,374 |
| 16,200 and 16,201 | `0x03` | 32 |
| 230,750 through 230,759 | `0x03` | 32 |

At 16,200 the [compact header](../../spec/consensus/pq-v06-block-format.md) stores the seal hash.
The [lab verifier](../../labs/pq/qnet-verify/README.md) stopped at the version byte on all ten
recent blocks. For block 16,199 the endpoint lacked the registry state at gap block 14,850.
Both [sidecar RPC names](../rpc/pq.md#eth_getpqsidecar) returned `-32601` for block 230,759.
These observations establish the header layout only. Signature validity remains unverified.

### Verification prices and registry, 21:03–21:06 IST

The same public endpoint reported `pqMeasuredGasBlock` at 12,600. Between blocks 12,599 and
12,600, `eth_getPqPrecompiles` changed the listed base gas for `0x0113` from 16,000 to 20,000
and for `0x0115` from 60,000 to 105,000. Both retained six gas per message word.

At block 245,021, `eth_call` to `0x0113` returned 1 for two valid ML-DSA-65 vectors and 0
after flipping the last signature bit in case 21. The cases in
`conformance/pq-sig/wycheproof/mldsa_65_verify_test.json` use different keys and signatures.

| Wycheproof case | Message bytes | Input bytes | Lowest successful gas limit | `eth_estimateGas` |
|---|---:|---:|---:|---:|
| 135 | 0 | 5,261 | 351,704 | 354,450 |
| 21 | 32 | 5,293 | 353,752 | 356,514 |

Both calls succeeded at the [calldata floor](../plans/pq-fork-ladder.md#eip-7976-calldata-floor)
of 15,000 + 64 gas per input byte. One gas less failed the floor check in each case.
The estimates differed by 2,064 gas. They cannot isolate the verifier's per-word charge.

For [row B](../pq/v06-activation-record.md#chain-5051), the endpoint returned block hashes
`0x8bd4ded1…` at 107,100 and `0x1fdcc35f…` at 107,110. At 245,021 the code at `0x009b`
matched all 22,282 bytes of the leanSig registry. At that same height, `0x0101` returned 1 for
the first vector in `crates/xone-evm/tests/vectors/leansig_0017.json` and 0 after flipping the
last signature bit. State at 107,099 and 107,100 was no longer available. The exact
transition and agreement across endpoints remain open.

## Historical run, 8–10 December 2026

The start, validator changes, incidents and test status below refer to the
[earlier genesis](qnet5051-add-validator.md) (`0xcffb1130…`). Keep its weekly rows separate
from the current chain when counting operating time.

### Start

| Item | Value | Source |
|---|---|---|
| Block 0 timestamp | 2025-12-08 01:33:03 | `eth_getBlockByNumber 0x0` |
| Block 1 | 2026-12-08 23:43:02 | `eth_getBlockByNumber 0x1` |
| First hybrid seal (`pqConsensusBlock`) | block 2,700 at 2026-12-09 01:13:39 | `eth_getBlockByNumber 0xa8c` |
| Epoch length | 900 rounds | genesis `xdpos.epoch` |

Block 0's timestamp is one year before block 1. The genesis file was made with that timestamp; the
chain did not run in that year. No block exists between them.

### Weekly status

| Date | Head | Epoch | Masternodes | QC signatures | Halts since last row | Notes |
|---|---|---|---|---|---|---|
| 2026-12-10 16:15 | 68,112 | 76 | 9 | 7 of 9 (23,691 B QCs) | 0 halts; 4 degraded periods (below) | 2 s blocks, roots equal on the validators |

### Masternode set changes

Each new masternode registered its ML-DSA-65 role keys (seal, vote, timeout) in the `0x…5051`
registry and was proposed with stake in the validator contract. It joins at the first epoch switch
whose gap block is after the proposal.

| When | Set | Change |
|---|---|---|
| 2026-12-08 23:43 (block 1) | 4 | four xOne validators from genesis |
| 2026-12-09 night | 5 | a GP5 validator joins; first canonical block 48,630 at 04:50 on 10 Dec |
| 2026-12-10, epoch 67 | 6 | an xOnePy validator joins |
| 2026-12-10 13:30:45, epoch 72 | 7 | an xOneC validator joins |
| 2026-12-10 14:30:47, epoch 74 | 8 | a legacy XDPoSChain (`pq5051`) validator joins |
| 2026-12-10, epoch 75 | 9 | an xOneTS validator joins |

### Halts and degraded periods

No full halt was recorded in this period. Degraded means blocks kept coming and roots stayed equal, but some rounds timed out.

| When | Severity | What happened | Cause | Fixed by |
|---|---|---|---|---|
| 2026-12-09 night to 10 Dec 04:50 | SEV3 | every 5th round timed out | the 5th masternode was in the set before its node sealed | the node started sealing |
| 2026-12-10 06:35 to 07:02 | SEV3 | the GP5 masternode stopped proposing | the node lost its peer links | the peers came back |
| 2026-12-10 14:34 to the epoch 75 switch (about 15:15) | SEV3 | the XDPoSChain masternode stopped at block 65,655 (8 masternodes, 7 voting: one seat of margin) | it computed a different receipt `cumulativeGasUsed` after a storage refund and rejected block 65,656 | the client was put on standby on purpose, then rejoined |
| 2026-12-10 15:44 and 15:53 to 15:56 | SEV3 | proposer turns skipped after the epoch 76 switch (max gap 33 s) | disk and CPU saturation on the host shared by five validators | the load ended |

### Key rotation and revocation tests

No rotation or revocation test was recorded for this period.

## What counts as an operating record

For one genesis, require at least four weeks of weekly rows and at least one rotation and one
revocation test with their results. Record the date, masternode, registry transaction, first
block where the key change took effect and the result for each test.
