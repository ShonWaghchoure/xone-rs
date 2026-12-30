# BN254 (alt_bn128): threat note and deprecation row

This note covers where xOne uses the BN254 curve, what a quantum attacker gains
from it, and what the optional `bn254DeprecationBlock` row does.

## Where BN254 is used

| Area | BN254 use |
|---|---|
| XDPoS v2 consensus: block seals, votes, timeouts, QC and TC | None. Seals and BFT messages use secp256k1 ECDSA, plus the PQ schemes of the devnet rows (ML-DSA, leanSig). |
| Epoch proofs, safety record, PQ key registry | None. These use hashes, ECDSA and the PQ schemes. |
| Peer-to-peer (RLPx, discovery) | None. secp256k1 ECIES and ECDSA. |
| Node code outside the EVM | None. In the node, only `crates/xone-evm` (`precompiles.rs`, `evm2_precompiles.rs`) links a BN254 library (arkworks `ark-bn254`). It uses it only to run the precompiles. |
| EVM precompiles 0x06 ecAdd, 0x07 ecMul, 0x08 ecPairing | Yes. These run for any contract that calls them (Byzantium and later; Istanbul prices). |

The only BN254 exposure is application contracts that call 0x06 to 0x08. These are mostly
Groth16 and PLONK verifiers, BLS-on-BN254 signature checks, and some bridges. Protocol state
and consensus safety do not depend on BN254.

Open item: no one has audited the deployed system contracts (0x88, 0x89, 0x90) for a call to
0x06 to 0x08. Their source has no pairing or curve code. Confirm this against the deployed
bytecode before an activation date is set.

## Threat

BN254 is a pairing-friendly elliptic curve. A cryptographically relevant quantum computer could
solve its discrete logarithm problem (Shor's algorithm). Even before that, the 2016 exTNFS
results put its classical security near 100 bits, not 128. A contract that trusts a BN254
pairing check accepts proofs or signatures that such an attacker can forge. The precompiles
still compute correctly. The risk is in what a contract concludes from the result.

## The row

`bn254DeprecationBlock` is an optional custom genesis `config` key, read into
`ChainSpec::bn254_deprecation`.

- It is null or absent by default. That is Never on every built-in network, Apothem and mainnet
  included. While it is Never, 0x06 to 0x08 run byte for byte as before, with the same gas, on
  both EVM engines (`crates/xone-evm/tests/bn254_deprecation.rs`).
- A block number is accepted on any XDC chain id, 50 and 51 included. An Ethereum-rules genesis
  refuses it, because Ethereum will set its own rule.
- From the row, a call to 0x06, 0x07 or 0x08 halts and burns the gas it was given. The calls
  are disabled, not repriced. The addresses stay precompiles (warm, no code). So a verifier
  that does not check `returndatasize` cannot read an empty success as a valid proof. Calling
  an address that holds no code would return an empty success.

This change sets no Apothem or mainnet block for the row. The activation date, and how it aligns
with an Ethereum BN254 deprecation EIP once one is final, is the owner's decision. The row can be
reworked to reprice instead of disable before any date is set.
