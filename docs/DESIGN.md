# Design

This page is the architecture map for contributors. Rule text lives in `spec/`. Decisions live in `docs/adr/`. Assurance commands live in [assurance/README.md](assurance/README.md).

## Shape

One Cargo workspace, toolchain pinned in `rust-toolchain.toml`. The shipped binary is `bin/xone` (package `xone`). Product crates sit under `crates/`. Test-only trees (`sim/`, `labs/`, `conformance/`, `tests/`, `fuzz/`) may use any workspace crate; ranked crates must not depend on them (`ci/check-layering.sh`).

The core is Rust ([ADR-001](adr/ADR-001-language.md)). geth-XDC at `conformance/PIN` is the oracle and is never linked. Integration is option (b) of [ADR-002](adr/ADR-002.md): pinned libraries, not a reth fork. From reth the workspace takes `reth-ecies` and `reth-network-peers` only, at one git revision (`ci/check-reth-pin.sh`). `deny.toml` refuses `reth-eth-wire`, `reth-network`, `reth-trie`, `reth-provider`, `reth-evm`, and `reth-chainspec`.

Default `xone` features are `jemalloc` and `evm2-backend`. `pq-devnet`, `rlpx-pq`, and `pq-profiles-lab` are off by default and are in no release profile (`bin/xone/Cargo.toml`).

## Crate boundaries

Dependency direction is a strictly lower rank (`ci/layering.py`). Only `xone-consensus` and `xone-node` may depend on `xone-signer` ([ADR-010](adr/ADR-010-signer-safety.md)).

| Rank | Crate | Owns |
|---|---|---|
| 0 | `xone-primitives`, `xone-keccak`, `xone-tls` | Shared types, hashing, the single rustls policy |
| 0.5 | `xone-pq-profile` | Lab PQ signature profiles |
| 1 | `xone-chainspec`, `xone-xdcx-precompiles` | Networks, genesis, fork schedules; XDCx privacy verifiers |
| 2 | `xone-state`, `xone-evm`, `xone-signer` | State access, EVM, keys and remote signer |
| 3 | `xone-consensus` | XDPoS V1 and V2 rules |
| 4 | `xone-executor` | Block execution |
| 5 | `xone-db`, `xone-snap` | Storage; snap/1 codecs |
| 6 | `xone-net`, `xone-sync` | devp2p; chain sync |
| 7 | `xone-builder`, `xone-rpc`, `xone-rpc-client` | Block building; JSON-RPC |
| 8–9 | `xone-node`, `xone` | Assembly and CLI |

`xone-db` is the crate that may hold unsafe code for MDBX (`libmdbx = "=0.6.6"`). Other product crates opt into `unsafe_code = "forbid"` and the workspace Clippy restriction lints.

## Protocol, EVM, consensus

- **Oracle.** Golden vectors are written by pinned Go programs under `conformance/` and never edited by hand. Replay runs on the candidate's own state ([ADR-003](adr/ADR-003-oracle.md)).
- **Wire.** Above RLPx, Hello, eth/100, eth/101, snap/1, and peer management are ours. XDPoS V2 rides eth versions 100 and 101.
- **Consensus.** `xone-consensus` implements XDPoS V1 and V2. Fork choice, insert, and the committed-floor refusal live in `xone-sync`. The V2 safety record is specified in [ADR-010](adr/ADR-010-signer-safety.md).
- **EVM.** Default engine is evm2. `--exec.backend revm` selects revm 43.0.3. System calls, special transactions, EIP-8141 frames, traces, and wide-balance guard paths run on revm ([exec-backend](ops/exec-backend.md)).
- **Wide balances.** XDC account balances are a big integer, not `U256`. The legal range in this client is `0 <= balance < 2^264` (`spec/state/account-leaf.md`). Leaf encoding and snap `AccountRange` bodies are ours so a wide value is not truncated.
- **Storage.** MDBX plus static segments. Publication is crash-safe across the database and static files ([ADR-005](adr/ADR-005-storage-and-publication.md)). Unwind restores whole prior records, never split nonce/balance deltas.
- **RPC.** Default HTTP bind is localhost. Served namespaces follow [ADR-008](adr/ADR-008-rpc-scope.md). Engine API traffic uses `--authrpc` and a JWT secret.
- **Limits.** Every queue has a bound and a named overflow action. Consensus work outranks RPC and sync ([ADR-007](adr/ADR-007-operations-limits.md)).

## Engineering invariants

These are the rules a change must keep. Catalogued proofs and their status words are in `docs/assurance/invariants.tsv` and the `verify-invariants` skill.

1. Do not change a consensus RLP encoding, a header hash, or a wire format.
2. A missing or unknown value stays unknown. Do not read it as absent, zero, or valid (`docs/process/README.md`).
3. The safety record only rises. A restore that would lower it is refused. One store directory holds one signer identity.
4. A reorg must not revert a committed block (`deep_reorg_below_the_committed_block_is_refused`).
5. Snap and bootstrap trust a pin and a QC quorum, not an unverified peer list.
6. Hybrid PQ signatures, where a chain enables them, require both the ECDSA part and the PQ part (AND). `pqOnly` stays refused until an owner decision (`docs/pq/policy.md`).
7. Default and release builds do not activate PQ. `ci/check-release-tree.sh` fails if lab or test-only crates enter the `xone` release tree.
8. Public docs and help text carry no private tracker ids (`ci/check-public-ids.py`).
9. A pull request that touches `xone-chainspec`, `xone-consensus`, `xone-evm`, or `xone-state` links its spec page and shows the differential result.

Change process, the ponytail ladder, and the two-axis review are in [process/README.md](process/README.md).
