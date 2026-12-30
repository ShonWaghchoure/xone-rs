# xone db unwind

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Roll a stopped node's chain head back to block N. Uses the same unwind as a peer reorg (Core::unwind_to). Refuses to go below the committed block (on XDPoS V2 usually the head less 3) unless --below-committed is given, or above the current head. The node must not be running.

Usage: xone db unwind [OPTIONS] --to <n>

Options:
      --datadir <dir>


      --to <n>
          Block number to become the new head.

      --below-committed
          Offline recovery: allow --to below the committed block. WARNING: this can undo blocks the network committed; use it only for a block the network agrees on. It recovers one node. A halted network goes on from that block only if a quorum of the committee of the next block has signed nothing past its round. Head, committed and finalized move together. Refused, with nothing changed and the lowest reachable block printed, when the history needed is pruned or --to is below the XDPoS V2 switch block. The signing safety record is kept, so a validator signs nothing for a round it may have signed before.

      --network <name>
          Built-in XDC network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, apothem, devnet, net2040]

      --chain <name>
          Built-in Ethereum network of the datadir (default: the network its chain marker records).

          [possible values: mainnet, sepolia, hoodi]

      --genesis <file>
          Genesis JSON the node runs with (as --override.genesis; that name is accepted too). Needed for a chain started from its own genesis file; the datadir's genesis hash must match.

      --chainspec <file>
          Fork table the node runs with (as --chainspec).

      --chainspec.update
          As the node flag: record a changed schedule whose changes all lie ahead of the head.

  -h, --help
          Print help
```
