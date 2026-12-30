# Optional faster release builds

The published `xone` tarball is still the portable `release` profile: thin LTO, one codegen unit, no `target-cpu`. That path is unchanged (`docs/ops/release.md`, `ci/release.sh`).

For local or operator builds that can spend longer at link time, the workspace has a `maxperf` profile (fat LTO, one codegen unit), the same shape as Reth's `maxperf`. It is not the default.

## Fat LTO

```sh
ci/build-maxperf.sh
```

writes `target/maxperf/xone`. It keeps the default features, so it runs on jemalloc like the release binary: an A/B against `release` then changes only the LTO and codegen settings. Before the script kept the default features it built with `--no-default-features`, which also swapped in the system allocator, so a maxperf comparison made with such a binary measured two changes at once. Measure all five the throughput and latency parity issue fixtures (or an equivalent local replay) against a `release` binary on the same host before keeping this as an operator artifact. Keep it only if the compute fixture moves by more than host noise (about 10 %).

## `target-cpu=x86-64-v3`

```sh
ci/build-maxperf.sh --cpu-v3
```

adds `-C target-cpu=x86-64-v3` (Haswell-class and later: AVX2, BMI2). This binary will not start on older CPUs. It is a separate artefact, never the portable default.

## PGO

`ci/build-pgo.sh` builds a profile-guided `xone` binary in two passes and writes `dist/pgo/xone-pgo` with `dist/pgo/manifest.txt`.

1. Pass 1 builds an instrumented binary with `-Cprofile-generate` into its own target directory (`pgo-instrumented`), so the instrumented binary never lands in `target/release`.
2. `ci/pgo-train.sh` checks the pinned inputs in `ci/pgo/training-inputs.sha256`, imports the pinned XDC block vector (Apothem blocks 0..1800, the in-repo replay from genesis) into a scratch datadir, then starts a node on that datadir with HTTP JSON-RPC on 127.0.0.1, no peers and no discovery, and sends the pinned corpus `ci/pgo/rpc-corpus.jsonl` (`eth_call`, `eth_getBalance`, `eth_getStorageAt`, `eth_getLogs` and block reads) in file order. The node is stopped with SIGTERM so it writes its profile.
3. The raw profiles are merged with `llvm-profdata merge`. The script uses the `llvm-profdata` of the pinned toolchain (`rustup component add llvm-tools`); a distribution `llvm-profdata` of an older LLVM cannot read the raw profile format and is rejected.
4. Pass 2 builds with `-Cprofile-use=<merged>` and `-Cllvm-args=-pgo-warn-missing-function`.

Both passes keep the default features, so the binary uses jemalloc like the release binary. Both use the path remapping and `SOURCE_DATE_EPOCH` of `ci/repro-check.sh`. The manifest records the commit, compiler, target, profile, features, flags, training input hashes, merged profile hash and binary hash.

```sh
rustup component add llvm-tools
ci/build-pgo.sh --repro          # release profile; --profile maxperf for fat LTO
ci/build-pgo.sh --smoke         # checks instrument, merge and profile-use on a small program
python3 ci/tests/test_pgo_pipeline.py
```

`--repro` builds pass 2 a second time from the same merged profile and compares the SHA-256 of the two binaries.

No XDC Mainnet block bodies from genesis are committed, so the default training blocks are the Apothem replay. To train on another block file, change the `blocks` line of `ci/pgo/training-inputs.sha256` on purpose; the manifest records the hash that was used.

This repository does not ship a PGO binary in `ci/release.sh`. `ci/build-maxperf.sh --pgo-help` still prints the older `cargo pgo` steps.

The optional JIT backend issue JIT named in the compute fixture interpreter gap issue stays on hold.

## What this does not change

- `ci/release.sh` and the musl tarballs still use `--release`.
- Default features, jemalloc, and the size budget in `ci/check-release-tree.sh` are unchanged.

## Opt-in PGO and post-link layout optimization (`XONE_RELEASE_OPT`)

- Default `ci/release.sh` builds are unchanged and do not enable PGO or post-link layout optimization.
- `ci/pgo-train.sh` also runs a deterministic snap-sync/bootstrap training phase (snapshot export, pinned snapshot import, and `check-db --json`), plus an optional external snapshot corpus via `--snap-corpus <file> --snap-pins <file>` (or `XONE_PGO_SNAP_CORPUS` / `XONE_PGO_SNAP_PINS`), so PGO and post-link layout profiles cover state-bootstrap and verification hot paths.
- `ci/build-pgo.sh --bolt` adds an optional `llvm-bolt` post-link layout pass on top of the PGO binary, retaining symbols and emitting relocations (`-C strip=none -C link-arg=-Wl,--emit-relocs`) until after layout optimization, merging multi-process `bolt.fdata*` outputs with `merge-fdata`, and stripping the final binary.
- `ci/release.sh` supports `XONE_RELEASE_OPT=pgo` (requires `XONE_PGO_PROFILE`) and `XONE_RELEASE_OPT=pgo-bolt` (requires `XONE_PGO_PROFILE`, `XONE_BOLT_PROFILE`, and `llvm-bolt`).
- Supported opt-in target: `x86_64-unknown-linux-musl` (`XONE_TARGETS=x86_64-unknown-linux-musl`). `aarch64-unknown-linux-musl` is currently unsupported and refused explicitly.
- Opt-in artifacts are written alongside the default release artifacts with a `-$XONE_RELEASE_OPT` suffix, verified under the same static, GLIBC, version-stamp, `.dep-v0`, and `XONE_SIZE_BUDGET` gates, and recorded under `xone:releaseOpt` in `xone-<version>.provenance.json`.
