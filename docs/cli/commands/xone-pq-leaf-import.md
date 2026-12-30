# xone pq leaf-import

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Monotonically import EIP-8559 used_leaf_ranges into a destination stateful XMSS leaf log after verifying genesis_hash chain binding and key match.

Usage: xone pq leaf-import [OPTIONS] --in <file> --log <file> --key <file> --password <file>

Options:
      --in <file>
          Input EIP-8559 used_leaf_ranges JSON file

      --log <file>
          Destination pq-leaf.log file (created or monotonically updated)

      --key <file>
          Encrypted XMSS keystore file (xone-pq-2)

      --password <file>
          Password file for --key

      --genesis <file>
          Genesis JSON file to derive genesis_hash and leaf rule

      --genesis-hash <0xHASH>
          32-byte genesis_hash for EIP-8559 chain binding

  -h, --help
          Print help
```
