# xone db inspect-account

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
One account: its row, storage slots and code, the storage root of the flat slots against the row, and with --state.disk trie rows the account and slots walked down the tries. Read-only; works while the node runs. Exit 1 on a mismatch.

Usage: xone db inspect-account [OPTIONS] <address-or-hash>

Arguments:
  <address-or-hash>
          A 20-byte address or the 32-byte keccak of one.

Options:
      --datadir <dir>


      --slots <n>
          Slots to list (default 0; all are counted and hashed).

      --json
          One JSON object instead of text.

  -h, --help
          Print help
```
