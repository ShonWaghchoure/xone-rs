# xone pq register-candidate

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Build the 3-signature PQRegistry.registerCandidatePQ bundle: signs the candidate leaf-0 PQ Proof of Possession and candidate ECDSA co-signature, prints the cold-owner consent digest, and emits full calldata when owner fields are provided.

Usage: xone pq register-candidate [OPTIONS] --keystore <file> --pq-key <file> --password <file>

Options:
      --keystore <file>
          Candidate ECDSA keystore v3 file

      --pq-key <file>
          Candidate PQ keystore file (xone-pq-2; XMSS signs strictly at leaf 0)

      --password <file>
          Password file for the ECDSA keystore (and PQ keystore unless --pq-password is set)

      --pq-password <file>
          Separate password file for --pq-key

      --chain-id <id>
          Chain id (required unless --rpc is given)

      --nonce <n>
          Candidate PQRegistry nonce (default 0, or read from --rpc)

      --rpc <url>
          Optional node RPC URL to read chainId and PQRegistry nonces[candidate]

      --owner-scheme <id>
          Cold-owner PQ scheme id (decimal or 0x hex) to assemble full calldata

      --owner-pk <hex|@file>
          Cold-owner PQ public key bytes (0x hex or @file)

      --owner-sig <hex|@file>
          Cold-owner PQ consent signature over ownerConsentDigest (0x hex or @file)

      --genesis-hash <0xHASH>
          32-byte genesis hash for --interchange-out chain binding

      --interchange-out <file>
          Optional new file (mode 0600) to write initial EIP-8559 used_leaf_ranges recording leaf 0

      --out <file>
          Optional new file (mode 0600) to write the JSON bundle

  -h, --help
          Print help
```
