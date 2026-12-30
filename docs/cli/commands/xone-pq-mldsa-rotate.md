# xone pq mldsa-rotate

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
The abort path of a leanSig 0x0017 switch: make a fresh ML-DSA-65 candidate key in --out-dir (the file name of --pq.keyfile, with copies of its -vote.json and -timeout.json siblings; mode 0600; an existing one is reused, never overwritten) and the self-rotation PQRegistry.rotateCandidatePQ calldata signed by the current ML-DSA key. Included while targetEpoch() is the epoch of a pending leanSig key, it replaces that key, which the registry retires; the node signs with the new key from that epoch. Prints JSON with the calldata; sends nothing.

Usage: xone pq mldsa-rotate [OPTIONS] --pq.keyfile <file> --out-dir <dir> --password <file> --candidate <address>

Options:
      --pq.keyfile <file>
          The <prefix>-seal.json current ML-DSA candidate key (0600)

      --out-dir <dir>
          Existing directory for the new key (not the directory of --pq.keyfile)

      --password <file>
          Password file of the ML-DSA key; it encrypts the new key too

      --candidate <address>
          The masternode (candidate) address

      --chain-id <id>
          Chain id (required unless --rpc is given)

      --nonce <n>
          PQRegistry nonces[candidate] (required unless --rpc is given)

      --rpc <url>
          Node RPC to read the chain id and the nonce (read only)

      --lightkdf
          scrypt N = 2^12 instead of 2^18 (test keys only)

  -h, --help
          Print help
```
