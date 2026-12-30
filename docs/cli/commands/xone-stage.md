# xone stage

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Look at, clear and copy out the pipeline stages of a datadir.

Usage: xone stage <COMMAND>

Commands:
  checkpoints  The stored checkpoint of each pipeline stage (headers, bodies, senders, execution, finish) and how far it is behind the head. The node's own import writes none. Read-only; works while the node runs.
  drop         Clear the staged rows and checkpoint of one stage: headers (with bodies), bodies, senders or finish. execution is refused: its rows are the chain and its state. The node must be stopped. Prints what it would clear and changes nothing without --yes.
  dump         Write a standalone datadir at --output whose head is --to, to run the blocks --from to --to again (xone db re-execute) without the source. The source is only read, also while its node runs. The copy is a whole datadir with the later blocks removed, so it needs the space of one; --to must be inside the history the datadir can unwind to. execution, hashing and merkle give the same copy: this node hashes and builds the state tries inside execution.
  help         Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
