# xone db prune

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Delete bodies, receipts and (via receipts) logs below the configured retention of a stopped datadir. Floors cannot rise into the consensus lookback. The node must not be running.

Usage: xone db prune [OPTIONS]

Options:
      --datadir <dir>


      --history.bodies <n>
          Blocks of bodies to keep; 0 keeps all.

      --history.receipts <n>
          Blocks of receipts to keep; 0 keeps all.

      --history.logs <n>
          RPC log window; receipts on disk follow --history.receipts.

      --prune.bodies <mode>
          As the node flag: full, distance:N, before:B or minimal.

      --prune.receipts <mode>
          As the node flag: full, distance:N, before:B or minimal.

      --prune.transaction-lookup <mode>
          As the node flag: full, distance:N, before:B or minimal.

      --network <name>
          Built-in XDC network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, apothem, devnet, net2040]

      --chain <name>
          Built-in Ethereum network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, sepolia, hoodi]

      --genesis <file>
          Genesis JSON the node runs with (as --override.genesis; that name is accepted too). Needed for a chain started from its own genesis file; the datadir's genesis hash must match.

      --chainspec <file>
          Fork table the node runs with (as --chainspec).

      --chainspec.update
          As the node flag: record a changed schedule whose changes all lie ahead of the head.

  -h, --help
          Print help
```
