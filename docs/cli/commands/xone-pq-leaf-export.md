# xone pq leaf-export

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Export EIP-8559 used_leaf_ranges from a stateful XMSS leaf log, bound to genesis_hash, and lock the source log against further signing.

Usage: xone pq leaf-export [OPTIONS] --log <file> --key <file> --password <file> --out <file>

Options:
      --log <file>
          Source pq-leaf.log file

      --key <file>
          Encrypted XMSS keystore file (xone-pq-2)

      --password <file>
          Password file for --key

      --genesis <file>
          Genesis JSON file to derive genesis_hash and leaf rule

      --genesis-hash <0xHASH>
          32-byte genesis_hash for EIP-8559 chain binding

      --no-pop-leaf-zero
          Do not include PoP leaf 0 in exported used_leaf_ranges

      --out <file>
          New output JSON file (mode 0600; never overwrites)

  -h, --help
          Print help
```
