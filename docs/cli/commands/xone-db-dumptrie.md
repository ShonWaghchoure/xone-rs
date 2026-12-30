# xone db dumptrie

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
The stored nodes (TrieNodes) of the account trie, or with --account of one storage trie: path, kind, size and hash. Read-only; works while the node runs. Exit 1 if a row does not decode. A datadir without --state.disk has no rows.

Usage: xone db dumptrie [OPTIONS]

Options:
      --datadir <dir>


      --account <address-or-hash>


      --max-depth <nibbles>
          Deepest path printed (default 64).

      --limit <n>
          Nodes printed (default 1000).

      --json
          One JSON object instead of text.

  -h, --help
          Print help
```
