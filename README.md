<h1 align="center">xOneRS</h1>

<p align="center">
  <strong>Engineering repository of the independent Rust execution client for XDC Network and Ethereum.</strong>
  <br />
  Workspace version 0.2.21 &middot; latest public release <a href="https://github.com/xOneSH/xone-rs/releases/tag/v0.2.21">v0.2.21</a> on <a href="https://github.com/xOneSH/xone-rs">xOneSH/xone-rs</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License: AGPL-3.0-or-later" /></a>
  <a href="https://xone.sh/docs/"><img src="https://img.shields.io/badge/docs-xone.sh-informational.svg" alt="Docs" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &middot;
  <a href="#workspace-map">Workspace</a> &middot;
  <a href="#gates-before-a-merge">Gates</a> &middot;
  <a href="#releases">Releases</a> &middot;
  <a href="#documentation">Docs</a>
</p>

---

This is the maintainers' working repository for xOneRS (binary `xone`). Public source, tags and release downloads live on [xOneSH/xone-rs](https://github.com/xOneSH/xone-rs). Changes land here first and reach the public repository as reviewed snapshots, so the public tree leaves out the paths listed in `ci/public-snapshot-exclude.txt` (for example `docs/evm2/` and `docs/plans/`).

## Contents

- [Quick start](#quick-start)
- [Supported networks](#supported-networks)
- [Workspace map](#workspace-map)
- [Gates before a merge](#gates-before-a-merge)
- [Releases](#releases)
- [Documentation](#documentation)
- [Security](#security)
- [License](#license)

## Quick start

The Rust toolchain is pinned in `rust-toolchain.toml`. `ops/check-build-deps.sh` lists the system packages a build needs; notes for [macOS](docs/ops/macos-arm64.md), [Nix](docs/ops/nix.md) and [WSL2](docs/ops/wsl2.md) cover other hosts.

```sh
git clone https://github.com/xOneSH/xone-rs.git && cd xone-rs
ops/check-build-deps.sh
cargo build --locked --release -p xone
./target/release/xone --version
./target/release/xone --network apothem --datadir ./apothem-data --http
```

JSON-RPC answers on `127.0.0.1:8545`, and `eth_chainId` returns `0x33` on Apothem. For a local chain with a funded developer account, run `./target/release/xone --dev`. The QNet devnet (chain 5051) needs a build with the `pq-devnet` and `rlpx-pq` features.

To run a published build instead, use the [v0.2.21 downloads](https://github.com/xOneSH/xone-rs/releases/tag/v0.2.21), [`dl.xone.sh/xone/latest.json`](https://dl.xone.sh/xone/latest.json), the image `docker.io/xonesh/xone:0.2.21`, the [xone.sh installer](https://xone.sh) or the [Browser Node Lab](https://xone.sh/browser-node/).

## Supported networks

| Network | Chain id | Flag | State on `main` |
|---|---|---|---|
| XDC Apothem testnet | 51 | `--network apothem` | Follow and RPC supported. Producing blocks is not open yet |
| XDC mainnet | 50 | `--network mainnet` | Not qualified. `--mine` needs `--mine.mainnet` |
| Private XDC devnets | any | `xone network init`, `--dev` | Follow, snapshot, archive and producing blocks all work ([devnet](docs/ops/devnet.md)) |
| XDC QNet (hybrid PQ devnet) | 5051 | `--network qnet` | Needs a `pq-devnet` + `rlpx-pq` build; full sync only ([QNet run record](docs/ops/qnet-run-record.md)) |
| Ethereum mainnet, Sepolia, Hoodi | 1, 11155111, 560048 | `--chain` | Experimental, driven by a consensus client ([ethereum](docs/ops/ethereum.md)) |
| net2040 | 2040 | `--net2040` | Retired on 1 Dec 2026. Past runs only |

The [support matrix](docs/ops/support-matrix.md) is generated from `docs/ops/capabilities.json` and links the evidence for each cell.

## Workspace map

| Path | Purpose |
|---|---|
| `bin/xone` | The `xone` node binary, its CLI and subcommands |
| `crates/xone-node` | Node assembly: configuration, services, lifecycle |
| `crates/xone-consensus` | XDPoS V1 and V2 consensus rules |
| `crates/xone-chainspec` | Built-in networks, genesis and fork schedules |
| `crates/xone-evm`, `crates/xone-executor` | EVM execution (evm2 by default, revm with `--exec.backend revm`) and block execution |
| `crates/xone-xdcx-precompiles` | XDCx precompiles (LGPL-3.0-or-later) |
| `crates/xone-state`, `crates/xone-db` | State access and storage |
| `crates/xone-sync`, `crates/xone-snap` | Chain sync, including snap sync |
| `crates/xone-net` | devp2p networking |
| `crates/xone-rpc`, `crates/xone-rpc-client` | JSON-RPC server and a blocking RPC client |
| `crates/xone-builder`, `crates/xone-signer` | Block building and signing |
| `crates/xone-tls` | The single TLS policy for every rustls endpoint |
| `crates/xone-primitives`, `crates/xone-keccak` | Shared types and hashing |
| `crates/xone-pq-profile`, `labs/pq` | Post-quantum signature profiles and lab tools, outside the default build |
| `conformance/`, `tests/`, `fuzz/`, `sim/` | Conformance harnesses, fault tests, fuzz targets and simulation |
| `ci/`, `ops/`, `verify/` | Gates and release scripts, operator tooling, verification inputs |

`ci/check-layering.sh` checks the dependency direction between crates.

## Gates before a merge

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
make premerge
make check
```

`make premerge` runs formatting, clippy (including the PQ feature builds) and the crate tests it lists. `make check` runs the repository checks: layering, fixtures, books, commit rules and the onboarding check. [CONTRIBUTING.md](CONTRIBUTING.md) has the full list and the pull request rules.

## Releases

| Step | Command |
|---|---|
| Build release artifacts (clean checkout at the tag) | `make release` |
| Check a release build from two clones | `make test-release` |
| Wrap the release tarball in an image | `make docker` |
| Build a multi-arch image index (never pushed) | `make image` |
| Local linux/arm64 binary (not a release) | `make arm64` |
| Publish to dl.xone.sh and Docker Hub | `make publish VERSION=vX.Y.Z` |

Release notes are in [CHANGELOG.md](CHANGELOG.md). The release process, signing keys and verification are in [docs/ops/release.md](docs/ops/release.md).

## Documentation

| Topic | Where |
|---|---|
| Documentation index | [docs/README.md](docs/README.md) |
| Operator book | [docs/operator](docs/operator/README.md) |
| CLI flags and commands | [docs/cli/flags.md](docs/cli/flags.md), [docs/cli/commands.md](docs/cli/commands.md) |
| JSON-RPC and GraphQL | [docs/rpc](docs/rpc/README.md) |
| Execution engine (evm2 and revm) | [docs/ops/exec-backend.md](docs/ops/exec-backend.md), [docs/evm2](docs/evm2) |
| Post-quantum research | [docs/pq](docs/pq/README.md), [docs/pq-ethereum](docs/pq-ethereum) |
| Developer guides | [docs/developers](docs/developers) |
| Architecture decisions | [docs/adr](docs/adr) |
| Assurance and audit records | [docs/assurance](docs/assurance), [docs/audit](docs/audit) |
| Planning | [docs/plans](docs/plans) |
| Performance notes | [docs/perf.md](docs/perf.md) |

## Security

Don't file a public issue for a vulnerability. [SECURITY.md](SECURITY.md) has the report channel, supported versions and response times.

## License

Copyright 2026 xOneSH. xOneRS is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (AGPL-3.0-or-later), with a commercial license available from xOneSH (see [LICENSING.md](LICENSING.md)). [`crates/xone-xdcx-precompiles`](crates/xone-xdcx-precompiles/NOTICE) is LGPL-3.0-or-later. [NOTICE](NOTICE) lists attributions.
