# xone db retire-history

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Move finalized archive changesets and change heights out of chain.mdbx into immutable files under static/history/. Archive datadirs only; the node must not be running. Run db compact afterwards to return the freed pages to the file system. Retired blocks cannot be unwound, and older builds cannot read them.

Usage: xone db retire-history [OPTIONS]

Options:
      --datadir <dir>


      --margin <blocks>
          Blocks below the head that stay in chain.mdbx (default 90000, at least 4096). The finalized and committed blocks bound it too.

      --epoch <blocks>
          Blocks per history file (default 100000). Fixed by the first run.

      --status
          Print what is retired (epoch files, bytes, retired end, rows a stopped run left) and change nothing.

  -h, --help
          Print help
```
