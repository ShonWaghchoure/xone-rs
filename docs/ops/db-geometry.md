# MDBX capacity and growth (`--db.max-size`, `--db.growth-step`)

`chain.mdbx` (under `<datadir>/xone`) is an MDBX memory map with an upper bound and a growth step.

| flag | default | bounds |
|---|---|---|
| `--db.max-size` | `1TB` | `16MB` ..= `8TB` (MDBX's limit with 4 KiB pages) |
| `--db.growth-step` | `64MB` | `1MB` ..= `--db.max-size` |

Sizes are bytes or a number with `KB`/`MB`/`GB`/`TB` (also `KiB`..`TiB`); every suffix is a power
of 1024. The TOML keys are `[sync] db_max_size` and `db_growth_step`, in bytes; `xone dumpconfig`
prints them.

- Startup validates both values and refuses an existing `mdbx.dat` larger than `--db.max-size`,
  naming the file and the flag, before the database opens.
- Raising `--db.max-size` on an existing database keeps every row: restart with the new value.
- When the map is full a write fails with an `MDBX_MAP_FULL` error that names `--db.max-size`; the
  failed transaction aborts and committed data is intact. Restart with a larger maximum.
- Durability (`SyncMode`, group commit) is independent of the geometry.
- Snap sync in both disk-state and memory-state mode creates `chain.mdbx` with the configured
  `--db.page-size`, `--db.max-size`, and `--db.growth-step`. The node checks these settings and
  any existing database before connecting to peers. Checking whether a datadir is empty does not
  create a database. Compaction keeps the existing page size. `xone snapshot import` has no
  database geometry flags and still creates the database with the default page size.
- A larger step means fewer remaps under heavy import; a smaller one means a smaller file on disk.

## Automatic compaction

`--db.autocompact` (off by default) rewrites `chain.mdbx` at a clean stop after a snap sync (once the store is closed) or at the next start after prune or finalization, only when `--db.autocompact.interval` (default 24h) has passed. After a snap sync in the same process, compaction stays deferred so the follower starts immediately and clean shutdown performs the reclaim. The live database is never replaced while it is open. The foreground command is `xone db compact`, with `--if-due` to skip the work when the interval has not passed.

Automatic compaction at a clean stop or at the next start reclaims space in place. It moves rows near the end of the database into free pages below them through ordinary transactions, then truncates the file. It does not create a second copy and never falls back to one. A pass stops after 120 seconds, 4,096 transactions, or a bounded amount of rewritten data, whichever comes first; a transaction already running finishes first. The database remains valid if the pass cannot move every row, and pending work is kept for a later attempt. The original geometry is saved before the pass and restored afterwards, including at the next start after a crash. Before moving rows, the automatic pass combines sparse adjacent storage leaves without changing their stored values. During this pass it truncates the file in steps of up to 4 MiB, then restores the configured growth step. The manual command `xone db compact` writes and installs a compacted copy of the whole database.

`xone import <file>` into a datadir compacts `chain.mdbx` itself once the import has finished and the database is closed, when it added blocks. A bulk import commits one block at a time and the rewritten pages stay in the file as free pages, so the file ends several times larger than its rows; compaction gives them back. The step uses the same swap as `xone db compact`, so a stop at any point leaves the old or the new database whole. It is skipped, with a note on stderr, when fewer than 64 MiB are free pages or the volume cannot hold the copy beside the old file (the live rows, an eighth more, and one growth step). `xone import --no-compact` leaves the file as the import wrote it. A skipped or failed compaction does not change the exit code.

### Stop grace for automatic compaction

A clean stop with pending, due `compact-work` can take several minutes: one Mainnet compaction took 238 seconds. The shipped systemd unit (`ops/xone@.service`) allows 15 seconds, and the Podman Quadlet (`ops/podman/xone.container`) allows 30 seconds. These defaults remain in effect for ordinary stops.

When the stop is about to compact and `NOTIFY_SOCKET` is available, the node sends one `EXTEND_TIMEOUT_USEC` notification requesting 15 minutes. The shipped systemd unit provides this socket because it enables the watchdog, and `NotifyAccess=all` also permits the notification from a supervised child. When the systemd watchdog is enabled, the node also sends watchdog notifications during that compaction, for at most the same 15 minutes. Without a notification socket, starting with --db.autocompact logs that the service or container stop timeout must allow 15 minutes. A compaction that hangs is still killed after the extension expires. If the process exits between the snap install and the follower start, the in-memory handoff is lost; the pending work remains on disk and the next start compacts it when `--db.autocompact` is enabled and the work is due.

For a systemd unit without notifications, or a systemd version older than 236, install a drop-in only for the instance that uses `--db.autocompact`:

```sh
sudo mkdir -p /etc/systemd/system/xone@mainnet.service.d
printf '[Service]\nTimeoutStopSec=15min\n' | sudo tee /etc/systemd/system/xone@mainnet.service.d/autocompact.conf
sudo systemctl daemon-reload
```

Container engines apply their own stop timeout. For the rootless Podman Quadlet, use `~/.config/containers/systemd/xone.container.d/autocompact.conf`:

```ini
[Container]
StopTimeout=900

[Service]
TimeoutStopSec=15min
```

Then run `systemctl --user daemon-reload`. With Docker Compose, set `stop_grace_period: 15m` for the service (the shipped follower compose file uses 20 seconds). With a direct stop, use `podman stop --time 900 <container>` or `docker stop --time 900 <container>`. These overrides also give a hung stop the longer timeout. If any supervisor kills the process during compaction, the next start repairs an interrupted swap and retries pending work when automatic compaction is enabled and due.

## Online state prune

`admin_prune` on a `--state.disk` node deletes the rows of `TrieNodes` that the head state trie does not reach, while blocks are imported. It answers `starting`, `alreadyRunning`, or `disabled` (memory state, `--gcmode archive`, or a snap sync or trie rebuild in progress). Rows are rewritten in place as blocks commit, so a healthy datadir has few or none of them; the prune is the remedy for leftovers, not a way to shrink the database. Freed pages go to the free list and are reused; `chain.mdbx` does not shrink (use `xone db compact` on a stopped node for that).

The prune reads every trie row once, in batches of 2,000 with a 10 ms rest between them. It keeps no progress: after a stop or a crash the next run starts from the first row. A node that is missing or does not match its hash ends the run with `state prune: aborted` in the log; nothing that cannot be proved dead is deleted. The result of a run is one log line and the metrics `xone_pruning_running`, `xone_pruning_last_duration_seconds` and `xone_pruning_reclaimed_bytes`.

`--pruning.full-trigger-free-mb` (free space on the datadir volume) and `--pruning.full-trigger-size-gb` (live database size) start it without an operator, at most once per `--pruning.full-trigger-cooldown` (default 24h). Both are off by default. Set the free-space line above the disk guard's stop line. History (bodies, receipts, logs) is pruned separately: `--prune.trigger.free-space` and `xone db prune`.

## Unclean stop of a group-commit node

A node that does not sign commits without fsync (`SafeNoSync`). After `kill -9`, a crash or a
full disk, every read-only `xone db` command (`stats`, `metadata`, `copy`, `compact`,
`segments verify`) fails with `MDBX_WANNA_RECOVERY`: MDBX must finish a recovery step that a
read-only open cannot do. With the node stopped, run `xone db recover --datadir <dir>`. It takes
the datadir lock, opens `chain.mdbx` read-write with the default geometry, its maximum raised
to fit a larger `mdbx.dat`, lets MDBX recover to the last commit it keeps, and closes. It does not sync,
replay or use the network. Then retry the command. It needs one growth step (64 MiB) of free
space and refuses with "free some space first" below that: on a full filesystem the read-write
open would die. A datadir run with a non-default `--db.max-size` or `--db.growth-step` has them
re-applied by the node on its next start.
