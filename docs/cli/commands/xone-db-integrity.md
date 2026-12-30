# xone db integrity

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Check a sample of blocks across the storage layers: segment files, canonical rows, body and receipt roots, the log index and the history rows. The same --seed and --sample pick the same blocks. Read-only, takes no lock, works while the node runs (a finding at the newest blocks during a reorg can pass on a second run). Prints the seed first. Exit 1 if any check fails.

Usage: xone db integrity [OPTIONS]

Options:
      --datadir <dir>


      --check <name>
          Run these checks only (default: all but state-root, which walks the whole state for up to 4 blocks).

          [possible values: all, segments, canonical, receipts, logindex, history, state-root]

      --skip-check <name>
          Leave these checks out.

          [possible values: segments, canonical, receipts, logindex, history, state-root]

      --sample <share>
          Share of the blocks to check, 0.0 to 1.0 (default 0.01). Segment files are always read whole.

      --seed <n>
          Seed of the sample (default: from the clock).

      --cache <file>
          Keep the size, mtime and SHA-256 of each closed segment file that passed, outside the datadir; a file with the same size and mtime is not read again.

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
