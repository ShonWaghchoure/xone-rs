# xone pq leansig-rotate

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Make a leanSig 0x0017 consensus key <prefix>-leansig.json beside the role keys (mode 0600; an existing one is reused, never overwritten) and the self-rotation PQRegistry.rotateCandidatePQ calldata: the current ML-DSA candidate key <prefix>-seal.json signs the rotation, the new key proves possession at leaf 0. Prints JSON with the calldata; sends nothing. A self-rotation does not bump the nonce, so it can be made ahead; the key takes effect at targetEpoch() of the including block. Building a key hashes every leaf of its range: minutes for 2^20 leaves. --auth leansig: for a seat with only a leanSig key, the current leanSig key signs the rotation at the last leaf of its range (the signer never uses that leaf), on a scratch copy of its key cache.

Usage: xone pq leansig-rotate [OPTIONS] --pq.keyfile <file> --password <file> --candidate <address>

Options:
      --pq.keyfile <file>
          The <prefix>-seal.json ML-DSA candidate key (0600); the leanSig key is written beside it. With --auth leansig: the <prefix>-leansig.json current key

      --auth <kind>
          Who signs the rotation: mldsa (the current ML-DSA candidate key, writes <prefix>-leansig.json) or leansig (the current leanSig key <prefix>-leansig.json, at the last leaf of its range, a leaf no consensus message uses; writes the next key to --out, default <prefix>-leansig-next.json)

          [default: mldsa]
          [possible values: mldsa, leansig]

      --out <file>
          --auth leansig: the next key file (default <prefix>-leansig-next.json; never the current key file)

      --password <file>
          Password file of the current key; it encrypts the new leanSig key too

      --candidate <address>
          The masternode (candidate) address

      --leaves-log2 <n>
          log2 of the leaf range (17..=32); 4 leaves per round

          [default: 22]

      --first-leaf <n>
          First leaf; 0 for the first leanSig key (leaf 0 is its proof of possession)

          [default: 0]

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
