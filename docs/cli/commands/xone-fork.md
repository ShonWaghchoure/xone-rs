# xone fork

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Serve a read-only fork of a datadir with state branches held in memory: xone_setBalance, xone_setNonce, xone_setCode and xone_setStorageAt write to the active branch, xone_createBranch, xone_switchBranch and xone_listBranches manage them, xone_simulateBranches runs one call on several, xone_profileCall counts its opcodes and call frames. Nothing is written to the datadir; no transaction is mined.

Usage: xone fork [OPTIONS] --datadir <dir>

Options:
      --datadir <dir>


      --fork-block <n>
          Block to pin (default: the head). Below the head the datadir must be --gcmode archive.

      --http.addr <addr>
          HTTP listen address (default 127.0.0.1)

      --http.port <port>
          HTTP listen port (default 8545)

      --ws
          Also serve WebSocket on the HTTP port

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
