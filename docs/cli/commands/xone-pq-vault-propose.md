# xone pq vault propose

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
vaultProposePQ: propose the vault's candidate on 0x88 with --value wei stake (default 10,000,000 XDC).

Usage: xone pq vault propose [OPTIONS] --vault <addr> --target <addr> --owner-pk <hex|@file>

Options:
      --vault <addr>
          The PQOwnerVault address

      --target <addr>
          The vault's candidate address

      --value <wei>
          Stake to send with the call, in wei (default 10,000,000 XDC); part of the signed statement

          [default: 10000000000000000000000000]

      --owner-pk <hex|@file>
          The owner PQ public key, hex or @file

      --scheme <id>
          Scheme id of the owner PQ key (default 0x2, ML-DSA-65)

          [default: 0x2]

      --signature <hex|@file>
          The owner PQ signature over the printed digest, hex or @file; without it the calldata carries an empty signature

      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

      --json
          Print one JSON object

  -h, --help
          Print help
```
