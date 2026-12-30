# Archive node (`--gcmode archive`)

An archive node keeps the state of every block from genesis. `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` and `eth_call` answer at any canonical block; a full node answers inside its state window and refuses older blocks with the typed `unsupported history` error.

## Start

```
xone --network net2040 --datadir <empty dir> --gcmode archive --syncmode full ...
```

- Accepted on an empty datadir only. The datadir keeps the mode (`Meta` row `gcmode`): a datadir synced with `full` refuses `--gcmode archive`, and an archive refuses `--gcmode full`. The error names the stored mode.
- Full sync only: `--gcmode archive` with `--syncmode snap`, `fast` or `--minimal` is refused at start (an archive has no history below a snap pivot or a snapshot anchor).
- ethstats reports `gcMode: archive`.

## XDC history retention

Choose `--gcmode archive` for historical **state**. To limit block history on an
XDC full node, use rolling windows measured in blocks. Leave `--history.chain`
at `all`. The `postmerge` cutoff applies only to Ethereum. XDC has no named
pruning points.

For example, to keep the latest 10,000 bodies and 20,000 receipts while serving
log queries over the latest 1,000 blocks, add these flags to the node command.

```text
--history.bodies 10000 --history.receipts 20000 --history.logs 1000
```

| Flag | What it limits | Default (`0`) on a full node |
|---|---|---|
| `--history.bodies` | Block bodies on disk | Keep all available bodies |
| `--history.receipts` | Receipts, including their logs, on disk | Keep all available receipts |
| `--history.logs` | The range served by `eth_getLogs` | Serve all available receipt history |

The node can keep older data for consensus checks, restart or a lagging
extension. In `--minimal` mode, zero lets the node prune bodies and receipts
down to the history needed for consensus and snap serving. Widening a window
does not recover deleted data. If `eth_getLogs` returns
`4444 pruned history unavailable`, retry the range on a node that still serves
those receipts and logs.

### Per-segment prune modes

`--prune.bodies`, `--prune.receipts` and `--prune.transaction-lookup` take one of
these modes. A `--prune.*` flag replaces the matching `--history.*` flag, and
giving both stops the node at start. No mode deletes above the committed block or
inside the consensus lookback. Deleted data does not come back.

| Mode | Keeps |
|---|---|
| `full` | Everything |
| `distance:N` | The latest `N` blocks, `N` at least 64 |
| `before:B` | Blocks from `B` on |
| `minimal` | Only what consensus and snap serving need; for the transaction index, the latest 64 blocks |

`--prune.account-history` and `--prune.storage-history` are the state window of
`--history.state`. It holds both, so give both the same `minimal` or
`distance:N` (`N` at least 3213). Transaction senders are not stored, so there is
nothing to prune for them. `--gcmode archive` refuses every mode but `full`.

`--prune.receipts.log-filter` is the same flag as `--history.retain-logs`. A kept
receipt is served by `eth_getLogs`, and by `eth_getTransactionReceipt` while the
block body is still held: with the body pruned, the transaction cannot be looked
up by its hash.

`xone db prune-checkpoints --datadir "$DATADIR" [--json]` prints, for each
segment, the recorded mode and the last pruned block.

For a one-time [offline prune](../cli/commands/xone-db-prune.md), stop the node
and back up the datadir first. Set `DATADIR` to its path. The command reads the
network from the chain marker and refuses a conflicting `--network`. Set at
least one nonzero body or receipt window. Setting `--history.logs` alone frees
no disk space.

```sh
xone db prune --datadir "$DATADIR" --history.bodies 10000 --history.receipts 20000
```

To seed an XDC archive from genesis, use full sync or import EraE files from a
node that holds every body and receipt. Stop the source node, then run:

```sh
xone --apothem --datadir "$DATADIR" export-erae "$FILES"
xone --apothem --datadir "$NEW_DATADIR" --gcmode archive import-erae "$FILES"
```

File names carry the network: `xdc` (chain 50), `apothem` (51), `devnet551`
(551), `devnet` (5551), `localnet` (5151), `net2040` (2040), `qnet` (5051), and
`xdc<chain id>` for any other XDC chain. The import checks every file against
the chain genesis, the blocks already held and the
[required blocks](../cli/flags.md) before it writes the first block, and then
executes each block. A file of another network is refused. On a running node,
`admin_exportEraHistory` and `admin_importEraHistory` do the same
([methods](ethereum.md#history-archives-era1-erae)).

EraE files cannot hold a block that carries a PQ epoch proof or an XDC subnet
header; the export stops with an error there. `download-erae --import`, the
Engine API backfill sources `--era.path` and `--era.url`, and the era1 and
consensus-layer `.era` commands require an Ethereum chain.

## How it is stored

Each block commit writes the block's changeset into `AccountHistory` and `StorageHistory`, keyed by state key then block, in the same MDBX transaction as the block; an unwind deletes them in its transaction. A read at block `n` is one cursor seek per key over the head's tables (`spec/state/changesets.md`, "Archive history").

Not served from the history yet: `eth_getProof` below the window, snap/1 at old roots, and the tracers.

## Growth

Measured on net2040 (`xone-rs-net2040-archive-follow`, full sync from genesis to 832,598 on 2026-11-14, a development build of that week), sampled every 5 minutes:

| range | `chain.mdbx` (state, changesets, history, indexes) | whole datadir (with the header, body and receipt segments) |
|---|---|---|
| 0 to 215k (blocks of 20,000+ transactions up to ~50k) | 4.56 GB | 20.3 GB |
| 215k to 793k (mostly empty blocks) | +0.47 GB, about 81 MB per 100k blocks | +2.38 GB, about 410 MB per 100k blocks |
| at 832,598 | 5.03 GB | 22.8 GB |

For comparison the full node on the same host (`xone-rs-net2040-follow`, same chain) holds a 2.9 GB `chain.mdbx` and a 20.6 GB datadir: on net2040 the history costs about 2.1 GB, almost all of it from the dense range. MDBX grows in 64 MB steps, so a figure per 100k blocks is rounded to that.
