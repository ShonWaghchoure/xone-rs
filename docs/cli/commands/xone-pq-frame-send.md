# xone pq frame-send

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Build, sign and submit a post-freeze Type 0x06 post-quantum frame transaction via eth_sendRawTransaction (auto-deploys the PQ frame account via CREATE2 on first use).

Usage: xone pq frame-send [OPTIONS] --key <file> --password <file> --to <addr>

Options:
      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

      --key <file>
          PQ account keystore file (xone-pq-2, mode 0600)

      --password <file>
          Password file for --key

      --to <addr>
          Target contract or recipient address for the SENDER frame

      --value <wei>
          Value in wei to send with the SENDER frame (decimal or 0x hex)

          [default: 0]

      --data <hex|@file>
          Calldata for the SENDER frame, hex or @file

      --salt <0xHASH>
          Optional 32-byte CREATE2 salt (default 0x00..00)

      --nonce <n>
          Override frame account nonce (default: eth_getTransactionCount pending)

      --gas <n>
          Execution gas limit for the SENDER frame (default 1000000)

      --state-gas <n>
          State gas limit for the SENDER frame (default 500000)

      --max-fee <wei>
          Total max_fee in wei for the Type 0x06 frame transaction

      --max-priority-fee <wei>
          Max priority fee per gas in wei

      --deploy
          Force including the CREATE2 DEPLOY frame even if code already exists

      --dry-run
          Build and sign the Type 0x06 transaction without submitting it

      --json
          Print one JSON object

  -h, --help
          Print help
```
