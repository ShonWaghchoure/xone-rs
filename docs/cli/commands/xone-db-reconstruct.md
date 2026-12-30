# xone db reconstruct

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Check that a complete retained block history is present, and record its header state roots as a resumable frontier. Blocks are not executed and state is not rebuilt. Writes the frontier atomically in bounded batches, and refuses a gap or a request that would move the frontier backward. The node must be stopped.

Usage: xone db reconstruct [OPTIONS]

Options:
      --datadir <dir>


      --from <n>
          First block (default: 0).

      --to <n>
          Last block (default: the current head).

      --batch <n>
          Blocks per atomic commit (default 64).

  -h, --help
          Print help
```
