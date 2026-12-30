"""Unsafe/FFI audit of the release tree of `xone` (normal + build dependencies, Linux).

Usage: cargo metadata ... | python3 -I ci/unsafe-audit.py <tree-file> <normal-file> > docs/assurance/<file>.md
<tree-file> is `cargo tree -p xone --target x86_64-unknown-linux-gnu -e normal,build --prefix depth --format '|{p}' --locked`: the exact package
set the build uses (cargo metadata alone unifies features across the whole workspace and
over-reports). The second tree uses -e normal,no-proc-macro. Metadata supplies paths, sources and manifests.
Counts the word `unsafe` in non-comment lines of each package's src/ (and build.rs),
read from the vendored registry sources. An approximation: it counts blocks, fns,
impls and traits alike, and macro-generated unsafe is invisible. FFI = `extern "..."`
blocks or fns, `#[link`, a `links =` key, or a `-sys` package.
"""
import collections
import json
import os
import re
import sys


def routes(path):
    # Workspace metadata can connect two selected packages through a disabled
    # feature. Read edges from the target tree, including repeated (*) nodes.
    children = collections.defaultdict(set)
    stack = []
    with open(path, encoding="utf-8") as tree:
        for line in tree:
            match = re.match(r"^(\d+)\|(\S+) v(\S+)", line)
            if not match:
                sys.exit(f"unexpected cargo tree line: {line!r}")
            depth, name, version = match.groups()
            depth = int(depth)
            if depth > len(stack) or (depth == 0 and (stack or name != "xone")):
                sys.exit(f"unexpected cargo tree depth or root: {line!r}")
            del stack[depth:]
            package = (name, version)
            if stack:
                children[stack[-1]].add(package)
            stack.append(package)
    if not stack:
        sys.exit("empty cargo tree")

    # Find a shortest route even when Cargo expands a longer one first.
    paths = {stack[0]: ("xone",)}
    queue = collections.deque(paths)
    while queue:
        parent = queue.popleft()
        for child in sorted(children[parent]):
            if child not in paths:
                paths[child] = (*paths[parent], child[0])
                queue.append(child)
    return paths


meta = json.load(sys.stdin)
real = routes(sys.argv[1])
normal = routes(sys.argv[2])
if not normal.keys() <= real.keys():
    sys.exit("expected normal dependencies within the release tree")


# Source traces in docs/assurance/memory-safety-statement.md. Recheck each
# route before carrying its label to another version. One example per package.
INPUTS = {
    ("alloy-primitives", "1.7.3"): "state address and slot key",
    ("alloy-rlp", "0.3.17"): "transaction and block",
    ("alloy-trie", "0.9.9"): "snap proof",
    ("anstream", "1.0.0"): "CLI argument error text",
    ("anstyle-parse", "1.0.0"): "CLI argument error text",
    ("anstyle-query", "1.1.5"): "CLI color environment",
    ("archery", "1.2.3"): "shared state tree node",
    ("aws-lc-rs", "1.19.0"): "RPC TLS record",
    ("aws-lc-sys", "0.47.0"): "RPC TLS record",
    ("base64", "0.23.1"): "RPC authorization header",
    ("block-buffer", "0.10.4"): "beacon header root",
    ("block-buffer", "0.12.1"): "WebSocket upgrade header",
    ("blst", "0.3.17"): "beacon committee signature",
    ("bytes", "1.12.2"): "HTTP body",
    ("clap_complete", "4.6.11"): "CLI shell choice",
    ("clap_lex", "1.1.1"): "CLI argument",
    ("const-hex", "1.19.3"): "eth_call hex data",
    ("crc32fast", "1.5.2"): "decompressed block archive",
    ("crossbeam-channel", "0.5.17"): "queued RPC job",
    ("data-encoding", "2.11.1"): "WebSocket upgrade header",
    ("evm2", "1.0.0"): "EVM transaction",
    ("flate2", "1.1.10"): "gzip block archive",
    ("foldhash", "0.2.0"): "discovery session key",
    ("futures-util", "0.3.34"): "WebSocket message",
    ("generic-array", "0.14.9"): "beacon header root",
    ("hashbrown", "0.17.1"): "discovery session key",
    ("hashlink", "0.12.2"): "discovery session key",
    ("http", "1.5.0"): "HTTP request",
    ("http-body", "1.1.0"): "HTTP body",
    ("http-body-util", "0.1.5"): "HTTP body",
    ("httparse", "1.10.1"): "HTTP request",
    ("hyper", "1.11.1"): "HTTP request",
    ("hyper-util", "0.1.21"): "HTTP connection",
    ("imbl", "7.0.2"): "flat state delta",
    ("imbl-sized-chunks", "0.2.0"): "flat state delta",
    ("itoa", "1.0.19"): "integer RPC id",
    ("libc", "0.2.191"): "RPC peer address",
    ("libmdbx", "0.6.6"): "RPC block hash",
    ("mdbx-sys", "13.11.0"): "RPC block hash",
    ("memchr", "2.8.3"): "RPC JSON error position",
    ("memmap2", "0.9.12"): "closed segment",
    ("mio", "1.2.4"): "RPC socket",
    ("nybbles", "0.4.9"): "state trie key",
    ("revm-bytecode", "43.0.0"): "contract code",
    ("revm-interpreter", "43.0.2"): "EVM instruction",
    ("ruint", "1.21.1"): "storage slot value",
    ("rustix", "1.1.6"): "data directory path",
    ("rustls", "0.23.46"): "RPC TLS record",
    ("rustls-pki-types", "1.15.1"): "RPC client certificate",
    ("serde_core", "1.0.230"): "RPC JSON object key",
    ("serde_json", "1.0.157"): "RPC JSON",
    ("sha1", "0.11.0"): "WebSocket upgrade header",
    ("sha2", "0.10.9"): "beacon header root",
    ("slab", "0.4.12"): "discovery ping node ID",
    ("smallvec", "1.16.5"): "snap account key",
    ("snap", "1.1.2"): "peer frame",
    ("tokio", "1.54.1"): "RPC socket",
    ("tokio-util", "0.7.20"): "discovery ping node ID",
    ("toml_parser", "1.1.5+spec-1.1.0"): "node configuration",
    ("tracing", "0.1.44"): "discovery session log field",
    ("tracing-core", "0.1.36"): "discovery session log field",
    ("tracing-journald", "0.3.2"): "discovery session log field",
    ("tracing-subscriber", "0.3.23"): "discovery session log field",
    ("tungstenite", "0.30.0"): "WebSocket frame",
    ("utf8parse", "0.2.2"): "non-ASCII CLI argument error text",
    ("winnow", "1.0.5"): "node configuration token",
    ("xone-db", "0.2.24"): "segment file",
    ("xone-keccak", "0.2.24"): "encoded trie node",
    ("zmij", "1.0.23"): "floating-point RPC id",
    ("zstd", "0.14.5"): "frozen segment or peer state chunk",
    ("zstd-safe", "8.4.0"): "frozen segment or peer state chunk",
    ("zstd-sys", "2.2.0+zstd.1.6.0"): "frozen segment or peer state chunk",
}

UNSAFE = re.compile(r"\bunsafe\b")
FFI = re.compile(r'\bextern\s+"[^"]*"|#\[\s*link\b')
rows = []
for p in meta["packages"]:
    package = (p["name"], p["version"])
    if package not in real:
        continue
    d = os.path.dirname(p["manifest_path"])
    files = [os.path.join(d, "build.rs")]
    for base, dirs, names in os.walk(os.path.join(d, "src")):
        files += [os.path.join(base, n) for n in names if n.endswith(".rs")]
    n_unsafe, ffi = 0, p["name"].endswith("-sys") or bool(p.get("links"))
    for f in files:
        if not os.path.isfile(f):
            continue
        for line in open(f, encoding="utf-8", errors="replace"):
            code = line.split("//", 1)[0]
            n_unsafe += len(UNSAFE.findall(code))
            ffi = ffi or bool(FFI.search(code))
    local = p["source"] is None
    route = normal.get(package, real[package])
    if len(route) == 1:
        why = "this repository"
    elif len(route) == 2:
        why = "direct dependency of xone"
    else:
        why = "via " + " > ".join(route)
    if package not in normal:
        why = "build only, " + why
    elif package in INPUTS:
        why = f"{INPUTS[package]} input, {why}"
    rows.append((p["name"], p["version"], n_unsafe, ffi, why, local))

rows.sort(key=lambda r: (-r[2], r[0], r[1]))
print("# Unsafe and FFI audit of the `xone` release tree\n")
print("Generated by `ci/unsafe-audit.sh`. Scope: normal and build dependencies of `bin/xone` on")
print("`x86_64-unknown-linux-gnu`, read from the package sources located by Cargo metadata.\n")
assert len(rows) == len(real), (len(rows), len(real))
print(f"Packages: {len(rows)}. With any `unsafe`: {sum(1 for r in rows if r[2])}. "
      f"Unsafe tokens in total: {sum(r[2] for r in rows)}. With FFI: {sum(1 for r in rows if r[3])}.\n")
print("The count is the word `unsafe` outside `//` comments in `src/` and `build.rs`. It is a measure of")
print("review effort, not of risk, and it cannot see unsafe that a macro generates. `cargo geiger`")
print("was not used (see the script header). Workspace crates are marked local. `forbid(unsafe_code)`")
print("is the workspace default; a crate that instead denies it is listed with its count.\n")
print("The `build only` label marks packages absent from `cargo tree -e normal,no-proc-macro`.")
print("Build tools can affect the executable. Input labels mark [paths traced in source](memory-safety-statement.md)")
print("for those versions. Other normal dependencies remain unclassified.\n")
print("| crate | version | unsafe count | FFI | reason it is in the tree | owner review |")
print("|---|---|---:|---|---|---|")
for name, ver, n, ffi, why, local in rows:
    print(f"| {name}{' (local)' if local else ''} | {ver} | {n} | {'yes' if ffi else 'no'} | {why} | pending |")
