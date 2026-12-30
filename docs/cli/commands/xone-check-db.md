# xone check-db

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Offline check of a datadir: every xone db integrity check (state-root included), xone db scrub, xone db verify-state, and every retired static/history file. Opens the datadir read-only and writes nothing. Exit 0 when all checks pass, 1 when any check fails, 2 when the datadir cannot be opened.

Usage: xone check-db [OPTIONS]

Options:
      --datadir <dir>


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
