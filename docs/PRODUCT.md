# Product

xOneRS is the independent Rust execution client (`xone`) for XDC Network and, experimentally, Ethereum. This page states the product goals, the networks it is for, and the work it will not take on. Qualification of each role lives in the [support matrix](ops/support-matrix.md) and the [README](../README.md) network table.

## Goals

1. **Reproduce XDC execution and XDPoS consensus** against the pinned geth-XDC oracle (`conformance/PIN`, [ADR-003](adr/ADR-003-oracle.md)). A rule without a `spec/` page and a vector is not a product rule.
2. **Stay an independent failure domain.** The workspace is a standalone Rust tree that uses selected crates as pinned libraries ([ADR-002](adr/ADR-002.md)). It does not link geth and does not fork reth.
3. **Qualify operators on evidence.** A support-matrix cell reads `working` only when a recorded run exists. Mainnet (chain 50) is not qualified for any role.
4. **Keep Ethereum execution experimental** until a released build follows a network to the head. Until then `xone --chain` is for testing, not for validators ([ethereum](ops/ethereum.md)).
5. **Align post-quantum research with Ethereum Hegotá work** (frame accounts, leanSPHINCS, leanXMSS votes) on lab and devnet chains, without activating those rules on XDC mainnet, Apothem, or Ethereum. The adopted next-signature profile is [eth-aligned-network-proposal.md](pq/eth-aligned-network-proposal.md).

## Networks and use cases

| Network | Product use | Current bar |
|---|---|---|
| Private XDC devnets (`xone network init`, `--dev`) | Follow, snapshot, archive, produce blocks | Working on recorded runs |
| XDC Apothem (51) | Follow and JSON-RPC | Working. Block production is not open |
| XDC mainnet (50) | Future follow, RPC, and signing | Not qualified. `--mine` needs `--mine.mainnet` |
| XDC QNet (5051) | Hybrid PQ XDPoS devnet | Needs a `pq-devnet` + `rlpx-pq` build; full sync only |
| Ethereum mainnet, Sepolia, Hoodi (`--chain`) | Execution client driven by a consensus client over the Engine API | Experimental; every support-matrix cell is `not-qualified` |
| Hegotá / PQ profile chains (labs, 5052–5059, frame accounts) | Multi-client and Ethereum-draft conformance | Research and lab; not a public XDC or Ethereum activation |

Conformance is multi-client in method: golden vectors from the pinned oracle, EEST and ethereum/tests fixtures, Hive, and differential runs. Passing those suites is evidence for the cases run. It is not a claim that every client agrees on every block.

## Non-goals

- Changing a consensus RLP encoding, a header hash, or a wire format ([CONTRIBUTING.md](../CONTRIBUTING.md)).
- Activating a PQ rule on chain 50, 51, or an Ethereum network. Gate Q in [governance-activation.md](pq/proposals/governance-activation.md) is the bar; missing evidence keeps the row `Unscheduled`.
- Claiming NIST CAVP, CMVP, or FIPS 140-3 validation. See [SECURITY.md](SECURITY.md) and [standards.md](pq/standards.md) section 7.
- Implementing the XDCx DEX or lending engines, or serving `XDCx*` RPC ([ADR-009](adr/ADR-009-xdcx-scope.md)).
- A C or C++ EVM through FFI, a JIT, or a parallel EVM without a measurement and an owner decision.
- Using `xone` as the execution client of an Ethereum validator before a recorded run with no missed duty caused by this client.
- Treating QNet, lab profiles, or Hegotá fixtures as production XDC or Ethereum.
- Shipping `labs/pq`, `pq-devnet`, `rlpx-pq`, or `pq-profiles-lab` in the default release build.

## How to read other docs

| Need | Where |
|---|---|
| Architecture and invariants | [DESIGN.md](DESIGN.md) |
| Threat model and PQ status | [SECURITY.md](SECURITY.md) |
| Operator runbooks | [operator](operator/README.md), [ops](ops/first-node.md) |
| Merge gates | [CONTRIBUTING.md](../CONTRIBUTING.md), `make premerge`, `make check` |
