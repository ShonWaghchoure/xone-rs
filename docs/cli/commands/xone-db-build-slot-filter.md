# xone db build-slot-filter

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Build the absent-slot filter of --state.slot-filter-mb from the HashedStorages rows, in one pass, and save it to <datadir>/xone/slot-filter.bin. Run it after an unclean stop or on a datadir that was synced without the filter; start the node with the same size. The node must be stopped.

Usage: xone db build-slot-filter [OPTIONS] --state.slot-filter-mb <n>

Options:
      --datadir <dir>


      --state.slot-filter-mb <n>
          Size of the filter in megabytes, as the node flag.

  -h, --help
          Print help
```
