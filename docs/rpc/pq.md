# Post-quantum JSON-RPC reference

Use positional JSON-RPC parameters. The listener must enable the namespace in the table.
These methods are for testing and integration. Field names are provisional. Check the gas schedule at the requested block.

| Method | Namespace | Build requirement |
|---|---|---|
| `eth_getPqAccount` | `eth` | `pq-devnet` |
| `eth_getPqPrecompiles` | `eth` | `pq-devnet` |
| `eth_getPqRoleKey` | `eth` | `pq-devnet` |
| `eth_getPqV05Registry` | `eth` | `pq-devnet` |
| `eth_getPqV05Account` | `eth` | `pq-devnet` |
| `eth_getPqKeysRoot` | `eth` | `pq-devnet` |
| `eth_getPqMigrationStage` | `eth` | `pq-devnet` |
| `eth_getPqEpochProof` | `eth` | `pq-devnet` |
| `xone_pqAccountStatus` | `eth` | Default or `pq-devnet` |
| `XDPoS_getPqSchedule` | `xdpos` | Default or `pq-devnet` |
| `xdc_pqPolicy` | `xdc` | Default or `pq-devnet` |

An unavailable method or disabled namespace returns `-32601`. Malformed arguments return
`-32602`. State reads can return `-32000` for a missing block or a block outside the retained
state window. See the [general error table](methods.md) for errors shared by all methods.

The account and role-key calls use the ordinary state block selector, including a block quantity,
tag, or EIP-1898 object. Omit the selector or pass null for `latest`.

## `eth_getPqAccount`

Parameters are a 20-byte hex address and optional block selector. This reads the account registry
at the selected state. The chain's PQ transaction fork controls use of the registry. The lookup
itself works on a chain without populated entries and returns `classical` when the address is absent.

The result contains `address` and `state`. For `hybrid`, it also contains `pqAlg` (hex quantity)
and `pqPublicKey` (hex data).

Captured on [chain 5051](https://rpc.xone.sh/5051) on 15 December 2026.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqAccount", "params": ["0x0000000000000000000000000000000000000000", "latest"]}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": {
    "address": "0x0000000000000000000000000000000000000000",
    "state": "classical"
  }
}
```

## `eth_getPqPrecompiles`

Pass an optional block number or tag. Omitted or null means `latest`. This reads the executor's
fork rules at that block number without reading historical account state. Invalid block arguments
return `-32602`, and a fork rule lookup failure returns `-32000`.

The result is an array. An empty array means no PQ verifier is active in the selected row.
The base row needs the chain's `pqBlock` to be reached. Additional verifiers require their
own fork rules, including `pqFixedVerifyBlock` for the fixed-layout row.
`name`, `address` and `input` identify the verifier and its layout. `algId`, `publicKeyBytes`,
`signatureBytes`, `baseGas` and `perWordGas` are hex quantities. `gasIsPlaceholder` is a boolean.
See [precompile activation and layouts](../pq/precompile-devnet.md).

On QNet 5051, query `0x3137` (12,599) and `0x3138` (12,600) to compare the last block before
`pqMeasuredGasBlock` with the first block under measured pricing.

| Address | Earlier base gas | Measured base gas | `perWordGas` | `gasIsPlaceholder` |
|---|---|---|---|---|
| `0x0113` | `0x3e80` (16,000) | `0x4e20` (20,000) | `0x6` | `true` then `false` |
| `0x0115` | `0xea60` (60,000) | `0x19a28` (105,000) | `0x6` | `true` then `false` |

The flag describes the whole address. At `0x0101`, `baseGas: "0x0"` means the scheme selects the
base charge. Verification still costs gas. With only the five core schemes the flag becomes `false`
at the measured fork. QNet also enables extended schemes. At `pqExtendedMeasuredGasBlock`,
seven SLH-DSA prices change, but the flag stays `true` because both Falcon prices remain
provisional. Use [the scheme table](../../spec/consensus/pq-v05-params.md#13-schemeid-table)
for individual prices.

The following [chain 5059](https://rpc.xone.sh/5059) capture from 15 December 2026 shows the earlier prices.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqPrecompiles", "params": ["latest"]}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": [
    {
      "address": "0x0000000000000000000000000000000000000113",
      "algId": "0x2",
      "baseGas": "0x3e80",
      "gasIsPlaceholder": true,
      "input": "publicKey || signature || message",
      "name": "VERIFY_MLDSA65",
      "perWordGas": "0x6",
      "publicKeyBytes": "0x7a0",
      "signatureBytes": "0xced"
    },
    {
      "address": "0x0000000000000000000000000000000000000115",
      "algId": "0x4",
      "baseGas": "0xea60",
      "gasIsPlaceholder": true,
      "input": "publicKey || signature || message",
      "name": "VERIFY_SLHDSA_SHA2_128S",
      "perWordGas": "0x6",
      "publicKeyBytes": "0x20",
      "signatureBytes": "0x1eb0"
    }
  ]
}
```

## `eth_getPqRoleKey`

Parameters are the validator address, a numeric role (0 seal, 1 vote, 2 timeout, 3 sign transaction),
a numeric registry epoch, and an optional state block selector. Both role and epoch are JSON
integers. Use the registry's epoch index. A chain without `pq_devnet` returns `-32602`.

`state` is `unregistered`, `revoked` or `active`. An active result adds `algId` (hex quantity),
`publicKey` (hex data), and the `validFromEpoch` and `validToEpoch` hex quantities.

Captured on [chain 5051](https://rpc.xone.sh/5051) on 15 December 2026.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqRoleKey", "params": ["0x0000000000000000000000000000000000000000", 1, 0, "latest"]}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": {
    "state": "unregistered"
  }
}
```

## `XDPoS_getPqSchedule`

Call with no parameters. `chainId`, `head` and scheduled heights are hex quantities.
`pqDevnetBuild` identifies whether the binary has `pq-devnet`. `pqTxActiveNext` reports
whether that build will apply PQ transaction rules to the next block.

| Fork fields | What they schedule |
|---|---|
| `pqBlock`, `pqConsensusBlock`, `pqStrictBlock`, `pqTxBlock` | PQ activation, consensus, strict mode and transactions |
| `pqFixedVerifyBlock` | Fixed-layout verifiers |
| `pqMeasuredGasBlock`, `pqExtendedMeasuredGasBlock` | Core and extended verification prices |
| `pqV06SidecarBlock`, `pqBackupSwitchBlock` | v0.6 sidecars and the switch to backup votes |
| `pqEcdsaFreezeBlock` | Blocks refuse classical ECDSA transactions (types `0x00` to `0x04`) |
| `pqFrameEcdsaFreezeBlock` | The pool and blocks stop accepting a secp256k1 (`0x81a1`) proof as the approval of a type `0x06` transaction |

A `null` height means the node has no activation scheduled for that fork. Older nodes
may omit fields, as in the capture below. An omitted field leaves the schedule unknown.

Compare each node's response with the [built-in QNet 5051 schedule](../../crates/xone-chainspec/genesis/qnet.json).
Expect `pqMeasuredGasBlock` at `0x3138` (12,600) and `pqExtendedMeasuredGasBlock` at `0x3840` (14,400).
Confirm that `pqDevnetBuild` is `true`. A price change applies when `head` reaches its height.

Captured on [chain 5052](https://rpc.xone.sh/5052) on 15 December 2026.

```json
{"jsonrpc": "2.0", "id": 1, "method": "XDPoS_getPqSchedule", "params": []}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": {
    "chainId": "0x13bc",
    "head": "0x12336",
    "pqBackupSwitchBlock": null,
    "pqBlock": null,
    "pqConsensusBlock": null,
    "pqDevnetBuild": false,
    "pqStrictBlock": null,
    "pqTxActiveNext": false,
    "pqTxBlock": null
  }
}
```

## `xdc_pqPolicy`

Call with no parameters. The result is null if the genesis has no `xonePqPolicy` row. Otherwise,
it returns the checked policy and its `policyHash`, plus the current `head` as a JSON integer.
The policy includes `version`, `minCategory`, `consensus` (pair, scheme, mode, aggregate),
`accounts` (schemes and mode), and `activation` (registration, hybrid, and pqOnly heights).
The `schedule` object reports the chain ID and fork settings from the chain spec. A scheduled
row has `"status": "scheduled"` and a hex `block` or `time`. An unset row has only
`"status": "not scheduled"`. Read `schedule.pqTxBlock` separately from `activation.registration`.
A policy registration height alone does not enable type `0x50`.

Captured at head 0 on an isolated lab node (chain ID 9933) running the
`xone-rs-v0.2.21-linux-arm64-pq` release build.
The node used the Net2040 genesis with a custom chain ID and an explicit `xonePqPolicy` row.
This release predates the `schedule` field.

```json
{"jsonrpc":"2.0","id":2,"method":"xdc_pqPolicy","params":[]}
```

```json
{
  "id": 2,
  "jsonrpc": "2.0",
  "result": {
    "accounts": {"mode": "hybrid", "schemes": [2, 3]},
    "activation": {"hybrid": 13500, "pqOnly": null, "registration": 11700},
    "consensus": {"aggregate": "none", "mode": "hybrid", "pair": "ecdsa+mldsa65", "scheme": 2},
    "head": 0,
    "minCategory": 3,
    "policyHash": "0xf4fa3184746e3a47a90a034e9a4bd27b2731c850ff7a68b8d1f26a5bcaffaaa9",
    "version": 1
  }
}
```

## v0.5 `PQRegistry` (`0x…009b`) views

A `pq-devnet` build also serves four read-only views of the standalone v0.5 `PQRegistry` at
`0x000000000000000000000000000000000000009b` and of the v0.5 migration stage. They read the
registry slots directly with the consensus reader, so the values follow the slot map of the
v0.5 registry specification. They do not read the legacy role-key registry `0x…5051` that
`eth_getPqRoleKey` reads. Block selectors are the ordinary ones; omitted or null means `latest`.
Epoch arguments are JSON integers or `0x` hex quantities. A hash the registry does not hold is
`null`. Quantities are `0x` hex.

| Method | Parameters | Result |
|---|---|---|
| `eth_getPqV05Registry` | `[block?]` | `address`, `block`, `deployed`, `epochLen`, `gapLen`, `freezeBlock`, `deadline1Block` (slot 0), `latestCommittedEpoch` (slot 8) |
| `eth_getPqV05Account` | `[address, epoch?, block?]` | `ownerPqHash` (slot 1), `voterPqHash` (slot 2), `candidate` (slot 3: `active`, `pending`, `retired`, `effective` for `epoch`), `nonce` (slot 4), `vault` (slot 5), `exitBridgeNonce` (slot 9) |
| `eth_getPqKeysRoot` | `[epoch?, block?]` | `epoch`, `pqKeysRoot` (slot 7), `latestCommittedEpoch`; without `epoch`, the latest committed epoch |
| `eth_getPqMigrationStage` | `[block?]` | `chainId`, `block`, `stage` (`inactive`, `stage1Registration`, `stage2Hybrid`, `stage3EcdsaFreeze`, `stage4PurePq`), `stageIndex` (0 to 4), `stage1Block`, `stage2Block`, `stage3Block`, `stage4Block` |

In `eth_getPqV05Account`, a candidate key is `schemeId`, `activationEpoch`, `keyHash` and
`publicKey`. The default `epoch` is `latestCommittedEpoch`. The effective key follows the
gap-block read rules: none when retired, else a pending rotation active at `epoch`, else the
active key if active at `epoch`. When the second argument is a block tag or an EIP-1898 object,
it is the block selector and `epoch` is the default.

`eth_getPqMigrationStage` reads the chain configuration, not state. `pending` is the next block.
It is `inactive` on every chain without the v0.5 stage rows.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqMigrationStage", "params": ["latest"]}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": {
    "block": "0x64",
    "chainId": "0x539",
    "stage": "inactive",
    "stage1Block": null,
    "stage2Block": null,
    "stage3Block": null,
    "stage4Block": null,
    "stageIndex": "0x0"
  }
}
```

## `eth_getPqV05Registry`

Parameters are an optional block selector. The result describes the v0.5 `PQRegistry` at
`0x…009b` in the selected state: `address`, `block`, `deployed`, the slot-0 configuration
(`epochLen`, `gapLen`, `freezeBlock`, `deadline1Block`) and slot-8 `latestCommittedEpoch`.
An empty registry reports the default `epochLen` `0x384` and `gapLen` `0x1c2`.

## `eth_getPqV05Account`

Parameters are a 20-byte address, an optional epoch, and an optional block selector. The result
holds `ownerPqHash` (slot 1), `voterPqHash` (slot 2), the slot-3 `candidate` record (`active`,
`pending`, `retired`, and `effective` for the epoch), `nonce` (slot 4), `vault` (slot 5) and
`exitBridgeNonce` (slot 9), plus the `address`, `block` and `epoch` read. A missing hash or
vault is `null`. The default epoch is `latestCommittedEpoch`. If the second argument is a block
tag or an EIP-1898 object, it is the block selector.

## `eth_getPqKeysRoot`

Parameters are an optional epoch and an optional block selector. The result holds `block`,
`epoch`, the slot-7 `pqKeysRoot` of that epoch (`null` if the epoch has no root) and
`latestCommittedEpoch`. Without an epoch, the latest committed epoch is used. A first argument
that is a block tag or an EIP-1898 object is the block selector.

## `eth_getPqMigrationStage`

Pass an optional block selector. `pending` means the next block. The result holds
`chainId`, `block`, `stage` (`inactive`, `stage1Registration`, `stage2Hybrid`,
`stage3EcdsaFreeze` or `stage4PurePq`), `stageIndex` (0 through 4) and the four activation
blocks (`stage1Block` through `stage4Block`). Unscheduled blocks are `null`. The call reads
the chain configuration.

## `eth_getPqEpochProof`

Pass an unsigned 64-bit epoch as a JSON integer or a `0x` hex quantity. Omit it or pass
`null` for the latest epoch for which the node has a verified Option B proof. An invalid
epoch returns `-32602`. The result is `null` if the node has no matching proof.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqEpochProof", "params": ["0x3ab"]}
```

A proof result contains the hex quantities `epoch`, `circuitVersion` and `proofBytes`,
the 32-byte hashes `lastBlockHash`, `headersRoot` and `pqKeysRoot`, and the hex-encoded
`proof`. The byte count in `proofBytes` is the length of the decoded proof.

## `eth_getPqSidecar`

In a `pq-devnet` build. Pass an optional block selector: a block number, a tag (`latest`,
`earliest`, `safe`, `finalized`), a block hash, or an EIP-1898 object (default `latest`).
`XDPoS_getPqSidecar` takes the same argument and returns the same result.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqSidecar", "params": ["0xb4"]}
```

The result is `null` when the node does not know the block, or keeps no settled WP v0.6
consensus sidecar for it under `<datadir>/pq-sidecars`. Otherwise it is the decoded sidecar:

- `blockNumber`, `blockHash`: the selected block.
- `sidecarBlockHash`: the block hash named inside the sidecar; `blockHashMatches` is `true`
  when the two are equal.
- `epoch`: the sidecar epoch key, the block number divided by the epoch length.
- `magic`: `XONESC06`.
- `stage`: `p2PqOnly` for `"XONESC06" || rlp([block_hash, qc_sigs, seal_sig])`, or `p1Hybrid`
  when the sidecar also carries the ECDSA counterparts.
- `size`: the byte length of the envelope.
- `sealSig`: `signature` (hex), `length`, `kind` and `leafIndex`.
- `qcSigs`: one entry per QC signature, in signer-bitmap order, with the same fields plus
  `index`. `qcSigs[i]` belongs to the `i`-th set bit of the Extra v3 signer bitmap.
- `ecdsaQcSigs` and `ecdsaSealSig`: only for `p1Hybrid`.
- `raw`: the hex envelope as stored.

`kind` is `leanSig` for a 2,540-byte scheme `0x0017` signature, `hybridMlDsa65` for a
3,374-byte hybrid ML-DSA-65 signature (65-byte ECDSA half and 3,309-byte ML-DSA-65 half), and
`other` otherwise. `leafIndex` is the little-endian value of the first four bytes of a
`leanSig` signature, and `null` for every other length. The method decodes the stored bytes
and does not verify the signatures. A stored sidecar that does not decode returns a server
error.

## `eth_getPqRegistrationReadiness`

Pass an optional block selector (default `latest`). The result reports the live P0
post-quantum registration of the `0x88` candidates in that block's state: `block`, `epoch`
(the block number divided by the epoch length), `registeredCandidates`, `totalCandidates`,
`registeredStake`, `totalStake`, `registeredStakeBps`, `thresholdBps` (`0x2328`, 9000) and
`meets90PctThreshold`. A candidate counts as registered when `PQRegistry` (`0x…009b`) holds
an effective candidate key for it at `epoch`; its stake is its `0x88` cap.
`registeredStakeBps` is the registered share of the total candidate stake in basis points,
or `0x0` when the total stake is zero. `meets90PctThreshold` is `true` from 9000 bps, the
P1 entry threshold of 90 percent of stake.

## `eth_getPqLeafAllowanceStatus`

Takes no arguments. The result is a list with one entry per stateful profile key set whose
key this node loaded: `keysetVersion`, `totalLeaves`, `remainingLeaves`, `remainingPctBps`,
`estimatedRemainingSeconds`, `alertLevel` (`0` ok, `1` warning, `2` critical, `3` exhausted),
`safetyStopTriggered` and `safetyStopMargin`. The entries are refreshed when a key loads, when
the leaf allowance policy is set at startup, and after each signature, so a node that has not
signed yet still reports its real state. The list is empty when no profile signer runs in this
process.

## `xone_pqAccountStatus`

`xone_pqAccountStatus(address, block?)` (served in every build) returns a per-address post-quantum exposure and ECDSA-closure report at `block` (default `latest`):

- `publicKeyExposed`: whether the address has sent a transaction (`nonce > 0`) or carries an EIP-7702/7851 delegation indicator.
- `code`: `kind` (`none`, `delegation`, `retired`, or `contract`) and optional `delegate`.
- `pqKey`: registered PQ account key when present, else `null`.
- `paths`: `open` or `closed` plus the governing chain rule for `classicalTransaction`, `eip7702Authorization`, and `ecrecover`.
- `verdict`: `classical`, `pq-key-added-old-path-open`, or `old-path-closed`.
- `undoNotes` and `chainSchedule`: reversibility notes and scheduled/not-scheduled chain-spec rows.
