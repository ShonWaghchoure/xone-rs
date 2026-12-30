# xone db migrate-log-index

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Rewrite the log index of a stopped node from one row per block to compressed bitmap shards, in batches that resume after an interrupt. Until the last batch the node reads and writes the old layout; a node run in between restarts the rewrite. A datadir made by this build already has the new layout. Needs free space for the new table; `xone db compact` returns the space of the old one to the disk.

Usage: xone db migrate-log-index [OPTIONS]

Options:
      --datadir <dir>


  -h, --help
          Print help
```
