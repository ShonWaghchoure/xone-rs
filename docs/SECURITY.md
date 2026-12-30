# Security model

This page is the contributor threat model. Vulnerability reports, supported versions, and release-signature keys are in the repository [SECURITY.md](../SECURITY.md). Cryptographic inventory and PQ research stay in [pq/threat-model.md](pq/threat-model.md) and [pq/standards.md](pq/standards.md).

Nothing on this page is a proof of the whole node. [memory-safety-statement.md](assurance/memory-safety-statement.md) records what the current checks cover.

## Assets

- Chain state, canonical head, and consensus certificates.
- Validator, node, and keystore secrets; the V2 safety record.
- Engine API JWT, RPC JWT, and TLS keys.
- Release artifacts and the minisign keys in `keys/`.
- Operator hosts: disk, datadir, and local RPC.

## Trust boundaries

| Boundary | Trusted side | Untrusted side | Default control |
|---|---|---|---|
| JSON-RPC HTTP/WS | Local operator | Any remote caller if the bind is opened | `--http.addr` / `--ws.addr` default to localhost; optional `--rpc.jwtsecret` |
| Engine API | Paired consensus client | Network | `--authrpc` on localhost; `--authrpc.jwtsecret` |
| P2P (RLPx, discv4, snap/1) | This node | Every peer | Message bounds, peer scoring, ban on hostile traffic ([ADR-007](adr/ADR-007-operations-limits.md)) |
| Datadir | This process | Other users on the host, backups | File modes; safety record and policy marker refuse a silent rollback |
| Oracle and fixtures | Pinned geth-XDC and committed vectors | Live network data | Vectors are inputs, not a substitute for header and QC checks |
| Release channel | minisign keys pinned in `keys/` | Download mirrors | Verify `SHA256SUMS.minisig` before trusting a tarball |
| TLS | `xone-tls` policy | Network | One rustls policy for every endpoint |

A host that is already compromised is outside the report scope in the root security policy. Traffic-volume denial of service alone is also out of scope; unbounded queues are still defects.

## Assumptions

**Keys.** Production XDC and Ethereum paths today sign with secp256k1. Masternode keys are recovered from seals, so an active validator key is public on chain. The same classical key often covers seals, votes, and timeouts ([pq/threat-model.md](pq/threat-model.md) section 4). Keystores and node keys are operator secrets; the node does not offer an RPC account manager for ordinary signing (`eth_sendTransaction` exists only under `--dev` impersonation).

**Network.** Peers, RPC clients, and snapshot sources are hostile until a check accepts their bytes. Bootstrap requires a pins file. Fast sync that trusts a validator list from a sync peer is refused by design (`docs/security/audit-map.md`, XDC-10).

**Consensus.** Header, body, QC, and TC checks are consensus-critical. A QC must bind the parent hash. The committed floor never moves down. Signer safety depends on a durable, monotonic safety record ([ADR-010](adr/ADR-010-signer-safety.md)). One client cannot activate a new consensus rule.

**Classical cryptography.** ECDSA on secp256k1 is the live scheme on XDC mainnet, Apothem, and Ethereum. Harvest-now-forge-later applies to every exposed account and masternode key. NIST IR 8547 dates are inputs for Track B; they are not an XDC fork schedule.

## Post-quantum status (honest)

State these facts; do not round them up.

- PQ is active on **QNet (chain 5051) only**, and only in a `pq-devnet` + `rlpx-pq` build: verify precompiles from `pqBlock` 1801, hybrid ECDSA+ML-DSA-65 seals/votes/timeouts/QCs from `pqConsensusBlock` 2700, hybrid RLPx on validators. User transactions on QNet stay ECDSA. See [pq/README.md](pq/README.md).
- Nothing PQ is active on XDC mainnet, Apothem, Ethereum, or the default release build.
- Hybrid verification is AND: both parts must verify. `pqOnly` is refused until an owner decision ([pq/policy.md](pq/policy.md)).
- Lab and profile chains (including Hegotá-aligned experiments) are research. They are not a production activation.
- `ci/acvp.sh` is self-tested conformance against NIST ACVP **sample** vectors. The script states that a pass is **not** a CAVP validation or a CMVP certificate.
- A crate that implements a FIPS algorithm is not a validated module. No library in [pq/implementations.md](pq/implementations.md) is approved as audited shipping crypto. xOneRS offers **no FIPS 140-3 build** of the TLS path ([pq/standards.md](pq/standards.md) section 7).
- Gate Q (spec, review, independent audit, two-client vectors, multi-client devnet, wallet/signer readiness, cost lab, governance) is open for any public-network PQ activation ([pq/proposals/governance-activation.md](pq/proposals/governance-activation.md)).
- Do not write that xOneRS is "post-quantum compliant", "NIST validated", or "FIPS certified".

## Tradeoffs contributors should not guess

- Prefer the existing check at the trust boundary over a new abstraction. Do not skip validation to satisfy the ponytail ladder (`docs/process/README.md`).
- Do not treat a passing ACVP sample, a lab timing, or a QNet run as a public-network security claim.
- Do not disable a consensus, snap, or signer check behind a flag. `nothing_in_the_crate_can_switch_a_check_off` is the intended shape.
- Opening RPC or metrics off localhost is an operator decision. Document the bind, auth, and vhost/CORS change; do not change the defaults in a drive-by patch.
- Shared libraries (libsecp256k1, `reth-ecies`) are accepted failure domains recorded in ADR-002. Replacing them needs a measurement and an owner decision, not a silent swap.

## Where to look next

| Topic | Path |
|---|---|
| Report a vulnerability | [../SECURITY.md](../SECURITY.md) |
| Audit finding map | [security/audit-map.md](security/audit-map.md) |
| PQ inventory and threat model | [pq/inventory.md](pq/inventory.md), [pq/threat-model.md](pq/threat-model.md) |
| Invariant ledger | [assurance/invariants.tsv](assurance/invariants.tsv) |
| RPC exposure | `spec/rpc/transport-exposure.md` |
