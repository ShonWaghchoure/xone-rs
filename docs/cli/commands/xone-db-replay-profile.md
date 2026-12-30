# xone db replay-profile

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Measure what importing a stored block range costs: copy the datadir to a scratch directory (it needs that much free space), unwind the copy below --from and import the range again with the node's own import. Reports the time of sender recovery, header verification, execution, trie commitment and MDBX commit, the page deltas of each table, and the bytes written per byte of state diff. The source datadir is only read; the copy is removed. --from must be inside the history the datadir can unwind to.

Usage: xone db replay-profile [OPTIONS] --from <n> --to <n>

Options:
      --state.disk
          The node runs with --state.disk (an XDC public chain datadir records it itself).

      --datadir <dir>


      --from <n>
          First block (at least 1).

      --to <n>
          Last block.

      --scratch <dir>
          Where the copy is made (default: the temporary directory).

      --json
          One JSON object instead of text.

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis).

      --chainspec <file>
          Fork table of a private chain (as --chainspec).

      --network <name>
          Built-in XDC network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, apothem, devnet, net2040]

      --chain <name>
          Built-in Ethereum network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, sepolia, hoodi]

  -h, --help
          Print help
```
