# xone pq frame-address

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Derive the deterministic CREATE2 post-quantum Type 0x06 frame account address for an xone-pq-2 account keystore (created by xone pq account-keygen).

Usage: xone pq frame-address [OPTIONS] --key <file> --password <file>

Options:
      --key <file>
          PQ account keystore file (xone-pq-2, mode 0600)

      --password <file>
          Password file for --key

      --salt <0xHASH>
          Optional 32-byte CREATE2 salt (default 0x00..00)

      --json
          Print one JSON object

  -h, --help
          Print help
```
