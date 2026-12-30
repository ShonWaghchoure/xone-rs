# xone pq keygen

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Make validator post-quantum keys: three ML-DSA role keys (mldsa65/mldsa87) or an encrypted EIP-8310 stateful XMSS/leanSig candidate keystore (xmss/leanxmss160), mode 0600, never overwriting existing files.

Usage: xone pq keygen [OPTIONS] --out <path> --password <file>

Options:
      --out <path>
          Path prefix for ML-DSA role files (<prefix>-{seal,vote,timeout}.json) or output path for an XMSS keystore (<path>.json + <path>.cache)

      --scheme <scheme>
          Consensus PQ scheme: mldsa65 (0x0002), mldsa87 (0x0003), or xmss / leanxmss160 (0x0016, stateful EIP-8310 keystore)

          [default: mldsa65]
          [possible values: mldsa65, mldsa87, xmss, leanxmss160]

      --password <file>
          Password file (mode 0600) that encrypts the keystore

      --leaves <n>
          Number of XMSS leaves to build (leaf 0 reserved for PoP, leaves 1.. for signing; --scheme xmss only)

          [default: 4096]

      --first-leaf <n>
          First XMSS leaf index (must be 0 so leaf 0 is available for PoP; --scheme xmss only)

          [default: 0]

      --threads <n>
          Parallel threads for XMSS tree build (1..=256; --scheme xmss only)

          [default: 1]

      --lightkdf
          scrypt N = 2^12 instead of 2^18 (test keys only)

  -h, --help
          Print help
```
