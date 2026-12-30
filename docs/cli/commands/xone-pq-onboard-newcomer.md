# xone pq onboard-newcomer

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
End-to-end post-freeze newcomer validator onboarding via Type 0x06 PQ frame transactions: calls PQRegistry.onboardPQNewcomer (and optionally PQOwnerVault.vaultProposePQ with --propose).

Usage: xone pq onboard-newcomer [OPTIONS] --key <file> --password <file> --owner <addr> --owner-key <file> --candidate <addr> --candidate-key <file>

Options:
      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

      --key <file>
          Funded PQ frame-account keystore file (xone-pq-2, mode 0600) that relays and pays gas/stake

      --password <file>
          Password file for --key (also default for --owner-key and --candidate-key)

      --owner <addr>
          Newcomer cold owner address (must have no code and no legacy 0x88 history)

      --owner-key <file>
          Newcomer cold owner PQ keystore file (xone-pq-2, mode 0600)

      --owner-password <file>
          Separate password file for --owner-key

      --candidate <addr>
          Newcomer validator candidate/coinbase address

      --candidate-key <file>
          Newcomer candidate PQ keystore file (xone-pq-2, mode 0600)

      --candidate-password <file>
          Separate password file for --candidate-key

      --salt <0xHASH>
          Optional 32-byte CREATE2 salt for the relayer frame account (default 0x00..00)

      --propose
          After onboardPQNewcomer mines, also submit PQOwnerVault.vaultUploadKYCPQ with --kyc (0x88.propose is onlyKYCWhitelisted) and then vaultProposePQ with --stake

      --kyc <string>
          KYC string the new vault uploads to 0x88 before --propose (required with --propose)

      --stake <wei>
          Stake in wei for --propose (default 10,000,000 XDC)

          [default: 10000000000000000000000000]

      --gas <n>
          Execution gas limit for onboardPQNewcomer SENDER frame (default 8000000)

      --state-gas <n>
          State gas limit for onboardPQNewcomer SENDER frame (default 20000000)

      --max-fee <wei>
          Total max_fee in wei for each Type 0x06 frame transaction

      --max-priority-fee <wei>
          Max priority fee per gas in wei

      --dry-run
          Build and sign onboardPQNewcomer without submitting

      --json
          Print one JSON object

  -h, --help
          Print help
```
