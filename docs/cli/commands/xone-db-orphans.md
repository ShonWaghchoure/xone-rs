# xone db orphans

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Count storage rows whose account is not in the account table; with --code also the bytecode rows no account of the head state names. Without --prune it is read-only, removes nothing and works while the node runs. --prune deletes the storage rows it counts (and with --code the bytecode rows) in bounded transactions; the node must be stopped. It is refused while the datadir keeps state history or side branches, which can still need those rows (--force overrides), and during a snap download.

Usage: xone db orphans [OPTIONS]

Options:
      --datadir <dir>


      --code
          Also the bytecode rows; pruned only with this flag.

      --sample <n>
          Examples to list (default 10).

      --prune
          Delete the orphan rows.

      --dry-run
          Check the gates and count what --prune would delete.

      --yes
          Delete; without it --prune changes nothing.

      --force
          Prune although history or side branches are retained.

      --json
          One JSON object instead of text.

  -h, --help
          Print help
```
