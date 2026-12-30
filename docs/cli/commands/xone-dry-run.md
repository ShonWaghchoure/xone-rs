# xone dry-run

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Rehearse an operation on a datadir without writing to it.

Usage: xone dry-run <COMMAND>

Commands:
  upgrade  Replay the last blocks of a datadir under a candidate fork schedule. chain.mdbx is opened read-only; the state before the window is rebuilt in memory from the changesets. Each block runs under the datadir's rules, which must reproduce the stored receipts, then under the candidate. Exit 1 when a check fails: a block the datadir's rules cannot replay from the datadir alone (a reward checkpoint), a block the candidate refuses or changes, a pending schema migration, or a broken invariant. A window that starts below the retired archive history is refused. Stop the node, or run it on a snapshot.
  help     Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
