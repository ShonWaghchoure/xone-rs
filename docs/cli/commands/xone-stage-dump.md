# xone stage dump

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write a standalone datadir at --output whose head is --to, to run the blocks --from to --to again (xone db re-execute) without the source. The source is only read, also while its node runs. The copy is a whole datadir with the later blocks removed, so it needs the space of one; --to must be inside the history the datadir can unwind to. execution, hashing and merkle give the same copy: this node hashes and builds the state tries inside execution.

Usage: xone stage dump [OPTIONS] --from <n> --to <n> --output <dir> <stage>

Arguments:
  <stage>
          [possible values: execution, hashing, merkle]

Options:
      --datadir <dir>


      --from <n>
          First block to run again (at least 1).

      --to <n>
          Last block; the head of the output.

      --output <dir>
          Empty or missing directory for the new datadir.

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
