# xone dry-run upgrade

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Replay the last blocks of a datadir under a candidate fork schedule. chain.mdbx is opened read-only; the state before the window is rebuilt in memory from the changesets. Each block runs under the datadir's rules, which must reproduce the stored receipts, then under the candidate. Exit 1 when a check fails: a block the datadir's rules cannot replay from the datadir alone (a reward checkpoint), a block the candidate refuses or changes, a pending schema migration, or a broken invariant. A window that starts below the retired archive history is refused. Stop the node, or run it on a snapshot.

Usage: xone dry-run upgrade [OPTIONS]

Options:
      --datadir <dir>


      --chainspec <file>
          Candidate fork table or genesis of the datadir's chain id.

      --override-fork <row=block>
          Schedule one fork row at a block in the candidate, as pragueBlock=<n>. The block must be at or below the head: the run fails when no replayed block runs under the change. XDC chains only; repeatable.

      --replay-blocks <n>
          Blocks up to the head to replay.

          [default: 16]

      --max-overlay-mb <n>
          Fail when the in-memory copy of prior values would be larger.

          [default: 2048]

      --check-migrations
          Fail when the datadir has a pending schema migration.

      --check-invariants
          Check the state root of the head tables, and on XDC chains the system contract rules of xone invariants on the state after the replay.

      --json
          One JSON report instead of text.

      --genesis <file>
          Genesis JSON of the datadir's private chain (as --override.genesis).

      --network <name>
          Built-in XDC network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, apothem, devnet, net2040]

      --chain <name>
          Built-in Ethereum network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, sepolia, hoodi]

  -h, --help
          Print help
```
