# xone db migrate

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run the registered schema migration steps of chain.mdbx up or down to --target, one committed step at a time. Takes the datadir lock: the node must be stopped. A downgrade across an irreversible step is refused before anything changes. To roll a release back, run this with the newer build, then start the older one.

Usage: xone db migrate [OPTIONS] --target <version>

Options:
      --target <version>
          Schema version to move to.

      --datadir <dir>


  -h, --help
          Print help
```
