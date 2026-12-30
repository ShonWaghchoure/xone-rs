#!/usr/bin/env python3
"""Public-id gate: the public tree carries no private tracker id, private repository or private commit.

The public tree is published from this repository, but its issue tracker, its pull requests and
its commit history are not. A reference to them means nothing to a public reader, so public text
says what was done in words instead.

Scope, default mode (the normal local gate: public docs and help output):
  - top-level *.md
  - docs/**  (.md, .json), without the paths listed in ci/public-snapshot-exclude.txt
    (docs/evm2/, docs/plans/, docs/prompts/, and the agent-text inventory page that quotes them), which the public snapshot leaves out; docs/cli/ and docs/config/schema.json are the generated
    help output (`UPDATE_DOCS=1 cargo test -p xone --bin xone -- config_schema flags_doc
    command_pages` keeps them equal to `xone --help`)
  - ops/**/*.md
Scope, --full (the snapshot gate, `release-v0.2.11/snapshot.sh`): every regular file of the tree,
  any type, code comments, scripts and config included. `.git` and symlinks are not followed;
  a binary file (a NUL byte in its first 8 KiB, or not UTF-8) is skipped. `--exclude PATH` (repeat)
  leaves out a path relative to --root; the snapshot gate needs none, because snapshot.sh removes
  the unpublished paths before it runs the gate.

Fails on:
  - tracker ids: GAP-, SEC-, PERF-, XSC-, XB-, XA-, TB-, SYNC-, XOR-AUD-, XOR-INT- (any XOR-*) and a number
  - issue or pull request references: `#123`, `issue 123`, `PR 123`, `xOneTS#12` and other `xOne*#n`
  - the tracker shorthand `I#123` and `P#123` (an issue or pull request of this project, 3 to 5 digits); a
    qualified upstream reference such as `ethereum/execution-apis#907` is not matched
  - any reference to a private repository of the project (the XDCIndia or xOneSH owner and a
    repository name starting with `xOne`), in a URL of any form (https, http, clone `.git`,
    `git@github.com:`, `ssh://`) or as a bare `owner/name` slug such as a `gh -R` argument;
    the public `xOneSH/xone-rs` (lower case) is not matched
  - a hex word of 7 to 40 characters that names a commit of this repository's history
    (`git cat-file`, peeled to a commit). Public xone-rs commits are not in this history, so they
    never match. Without a git directory the gate refuses to run instead of skipping the check.
  - a file name that is a private reference: a name that is only an issue number (`docs/decisions/5235.md`; a
    zero-padded record number such as `0135-storage-architecture.md` is not one), `issue-12`, `pr-12` or
    `pull-12` in a name, and every pattern above or below when it occurs in the path. Name the file after its topic.
  - an IPv4 literal (a dotted quad of four decimal octets 0 to 255 without leading zeros, set off from other
    word characters and dots, so a longer dotted number such as an OID is not read as an address), unless it is
    in an address block no public host sits at or is a documented exception (see the allowlist)
  - --full only: the same references built by joining constant strings: Python + and adjacent literals,
    Python f-strings and constant variables, Rust concat! and format!, and shell quoted fragments and
    constant variables. A multiline join is reported at its first line. The original text is still checked.
  - an internal host name: a host under the project's own domain with at least one label before it (the bare
    domain and a mail address on it are not host names), and a short numbered lab host token (the three-letter
    chain prefix, a zero and one or two digits, as a whole word). A long hex string that starts the same way
    is an account address, not a host, and is not matched. A mail address on a sub-domain (a plain local part,
    no colon, and no port after the host) is not a host name either.

Allowlist (keep it short; each entry says why):
  - upstream issue numbers written with the project name: `geth #n`, `geth-XDC #n`, `XDPoSChain #n`,
    `go-ethereum #n`, `go-ethereum#n`, `Besu #n`, `nethermind #n`,
    `reth #n`, `Nethermind #n`, `erigon #n`, `Lighthouse #n`, `PQAI #n`, `ethereum/<repo>#n`
  - block numbers written `block #n` or `headers #n`, and CSS colours (`color:#555`)
  - docs/ops/first-mint-local.md: the recorded `--dev.seed 'cold598-#598'` command input; the block
    hashes recorded below it come from that seed
  - upstream pull request numbers of other public projects, each keyed by file and exact text:
    docs/pq/hybrid-kem.md `bnb-chain/BEPs PR 708`; docs/pq/precompile-lab.md `(PR 736, merged` (bnb-chain/BEPs),
    `ethereum/EIPs PR 12812` and `Bor PR 2516` (0xPolygon/bor). These are citations of public sources that
    the reader can open, not references to this project's tracker
  - ci/test-check-commits.sh: `XOR-INT-01` and `Refs #1`, the fixture commit messages of the
    audit-id exemption that ci/check-commits.sh tests
  - files: this script and ci/tests/test_check_public_ids.py, whose fixtures are the patterns
    themselves (synthetic repository names and numbers only)
  - ci/tests/test_check_public_export.py: the joined synthetic issue references in six exact fixture lines
    (JOIN_ALLOW), which test that the release-export gate finds or leaves out private references; direct references
    and other joined references in that file are still reported
  - IPv4 literals: the IANA special-purpose blocks (loopback, 0.0.0.0/8, the broadcast address, private 10/8,
    172.16/12 and 192.168/16, link-local 169.254/16, shared 100.64/10, 192.0.0.0/24, benchmarking 198.18/15,
    the documentation ranges 192.0.2/24, 198.51.100/24 and 203.0.113/24, multicast 224/4, reserved 240/4): no
    public host sits there. Also two public DNS resolvers (1.1.1.1, 8.8.8.8) and the placeholder block 1.2.3.0/24,
    which tests and examples use, and the values of IP_ALLOW_FILE keyed by file and exact text (test prefixes of
    the ASN-map tests, a /24 next to the documentation range, a BSI section number written as a dotted quad, and RFC 5053 section numbers).
    The published bootnode lists (BOOTNODE_LISTS) may carry an address only as the host of an enode URL (a
    bootnode must name its address); a mention in a comment of those files is a hit. Lock files are not scanned
    for IPv4 literals (third-party version numbers and hashes); host names are still checked there.
  - host names: the public network services that the shipped defaults and docs name, and one API group name
    (HOST_ALLOW, each with its reason). Any other host under the project domain is a hit.

Usage: check-public-ids.py [--root DIR] [--git-dir DIR] [--full [--exclude PATH]...]
  --root     tree to scan (default: this repository; the snapshot gate passes the archived tree)
  --git-dir  git directory whose history defines private commits (default: the one of --root)
Exit 0: clean. Exit 1: hits, one `path:line: kind: text` per hit. Exit 2: usage or no git history.
"""
import argparse, fnmatch, ipaddress, os, re, subprocess, sys
from bisect import bisect_right

PREFIX = re.compile(r"(?<![A-Za-z0-9-])(?:GAP|SEC|PERF|XSC|XB|XA|TB|SYNC|XOR-[A-Z]+)-\d{1,5}\b")
UPSTREAM = r"(?<!geth-XDC )(?<!XDPoSChain )(?<!go-ethereum )(?<!nethermind )(?<!headers )(?<!block )(?<!geth )(?<!Besu )(?<!reth )(?<!Nethermind )(?<!erigon )(?<!Lighthouse )(?<!PQAI )"
ISSUE = re.compile(UPSTREAM + r"(?<![&\w/\]:])#\d{1,5}\b(?!-)")
WORDREF = re.compile(r"\b(?:[Ii]ssues?|PRs?|[Pp]ull [Rr]equests?)\s+\d{2,5}\b")
REPOREF = re.compile(r"\bxOne\w*#\d+")
SHORTREF = re.compile(r"(?<![\w/#.-])[IP]#\d{3,5}\b")
PRIVREPO = re.compile(r"(?<![\w.-])(?:XDCIndia|xOneSH)/xOne[\w.-]*")
HEX = re.compile(r"(?<![\w])[0-9a-f]{7,40}(?![\w])")
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4 = re.compile(r"(?<![\w.])(?:" + _OCTET + r"\.){3}" + _OCTET + r"(?!\w)(?!\.\d)")
# a host under the project domain (a label before it), or a short numbered lab host token
INTERNAL_HOST = re.compile(r"(?<![\w.])(?:[A-Za-z0-9-]+\.)+xdcindia\.com(?![\w-])|(?<!\w)xdc0\d{1,2}(?![A-Za-z0-9_])", re.I)
MAIL_LOCAL = re.compile(r"(?:^|[\s<(\[=,;\x22\x27])[\w.+-]+@$")  # a plain local part, not user:secret@host
ENODE_AT = re.compile(r"enode://[0-9a-fA-F]{128}@$")

ALLOW_TEXT = [  # (path or None for every file, exact text that may carry a hit)
    ("docs/ops/first-mint-local.md", "--dev.seed 'cold598-#598'"),
    # upstream pull requests of other public projects, cited as sources (see the header)
    ("docs/pq/hybrid-kem.md", "bnb-chain/BEPs PR 708"),
    ("docs/pq/precompile-lab.md", "(PR 736, merged"),
    ("docs/pq/precompile-lab.md", "ethereum/EIPs PR 12812"),
    ("docs/pq/precompile-lab.md", "Bor PR 2516"),
    ("ci/test-check-commits.sh", "XOR-INT-01"),
    ("ci/test-check-commits.sh", "Refs #1"),
]
# IPv4 blocks that name no public host, and a few values tests and examples use (see the header)
IP_OK_NETS = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "0.0.0.0/8", "255.255.255.255/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "192.0.2.0/24", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "1.1.1.1/32", "8.8.8.8/32", "1.2.3.0/24")]
# path: exact address texts that may appear in that file only, each a made-up value or not an address
IP_ALLOW_FILE = {
    "ci/test-packaging.sh": {"6.7.8.9"},  # placeholder in a launcher test
    "crates/xone-builder/tests/pq_tx_pool.rs": {"203.0.114.7"},  # a /24 next to the documentation range, on purpose
    "crates/xone-net/src/peers/trusted.rs": {"1.0.0.0", "128.0.0.0", "45.6.7.8", "50.0.0.1"},  # ASN-map test prefixes
    "crates/xone-net/src/discv4.rs": {"100.128.0.1"},  # the first address above the shared 100.64/10 block, a boundary case
    "crates/xone-node/tests/p2p_asmap.rs": {"1.0.0.0", "128.0.0.0"},  # ASN-map test prefixes
    "docs/ops/asmap.md": {"1.0.0.0"},  # the ASN-map file format example
    "docs/pq/standards.md": {"5.3.4.1"},  # a section number of a BSI guideline
    "crates/xone-net/src/monad/raptor.rs": {"5.4.4.1", "5.4.4.2", "5.4.4.3", "5.4.2.3"},  # RFC 5053 section numbers
}
# published bootnode lists: an address may be the host of an enode URL there, and nowhere else in those files
BOOTNODE_LISTS = ("ops/bootnodes/*.txt", "crates/xone-node/src/bootnodes/*/*.txt")
LOCKFILES = {"Cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "poetry.lock"}
# (path or None for every file, host, reason): public network services and one API group name
HOST_ALLOW = [
    (None, "stats.xdcindia.com", "the public network stats service: the default of the ethstats flag and of ops/run-xone.sh"),
    (None, "skynet.xdcindia.com", "the public network monitor that the follow guides link to"),
    ("ops/integrations/stereum/xone-follower.yaml", "xone.xdcindia.com", "an apiVersion group name, not a host that is dialled"),
]
ALLOW_FILES = {"ci/check-public-ids.py", "ci/tests/test_check_public_ids.py"}
# Synthetic joined fixtures of the release-export test: only the named issue reference, assembled on one of
# these exact lines of this file. Every other reference, in this file or elsewhere, is still reported.
JOIN_ALLOW = {
    "ci/tests/test_check_public_export.py": {
        'self.write("docs/plans/plan.md", "Private " + "#" + "1234\\n")': '#1234',
        'self.write("crates/a/tests/revert_mutants_a.rs", "// " + "#" + "1234\\n")': '#1234',
        'self.write("conformance/hive/results/run.txt", "#" + "1234\\n")': '#1234',
        'self.write("ops/update-private.sh", "#" + "1234\\n")': '#1234',
        'self.write("crates/a/tests/other.rs", "// " + "#" + "1234\\n")': '#1234',
        'self.write("README.md", "Private " + "#" + "4321\\n")': '#4321',
    },
}
ALLOW_COMMITS = set()  # empty: no private commit is public
SUFFIXES = (".md", ".json", ".1", ".fish", ".bash", ".zsh")
BARE_NUMBER_NAME = re.compile(r"[1-9]\d{0,4}")  # the stem of a file named only with an issue number
NAME_ISSUE = re.compile(r"(?i)(?<![a-z0-9])(?:issue|pr|pull)[-_]\d{1,5}(?![0-9])")


def name_hits(rel):
    """Private references in a file name (the path): the content patterns, and a name that is only an issue number."""
    for kind, rx in (("tracker id", PREFIX), ("issue ref", ISSUE), ("issue ref", WORDREF), ("issue ref", SHORTREF),
                     ("private repo ref", REPOREF), ("private repo", PRIVREPO), ("issue ref", NAME_ISSUE)):
        for m in rx.finditer(rel):
            yield kind, m.group(0)
    for m in INTERNAL_HOST.finditer(rel):
        yield "internal host name", m.group(0)
    if BARE_NUMBER_NAME.fullmatch(os.path.basename(rel).split(".")[0]):
        yield "issue ref", os.path.basename(rel)


def ipv4_hits(rel, line):
    """IPv4 literals of a line that no allowance covers (see the header)."""
    if os.path.basename(rel) in LOCKFILES:
        return
    for m in IPV4.finditer(line):
        txt = m.group(0)
        if any(ipaddress.IPv4Address(txt) in net for net in IP_OK_NETS) or txt in IP_ALLOW_FILE.get(rel, ()):
            continue
        if any(fnmatch.fnmatchcase(rel, g) for g in BOOTNODE_LISTS) and ENODE_AT.search(line[:m.start()]):
            continue
        yield txt


def host_hits(rel, line):
    """Internal host names of a line that no allowance covers (see the header)."""
    for m in INTERNAL_HOST.finditer(line):
        txt = m.group(0)
        before, after = line[:m.start()], line[m.end():]
        if before.endswith("@") and MAIL_LOCAL.search(before) and not re.match(r":\d", after):
            continue  # a mail address on a sub-domain, not a host that is dialled
        if any(p in (None, rel) and txt.lstrip("-").lower() == h for p, h, _ in HOST_ALLOW):
            continue
        yield txt


def snapshot_excluded(root):
    """Paths the public snapshot leaves out, from ci/public-snapshot-exclude.txt (one per line, # comments).
    A tree without that file (an archived or partial tree) leaves nothing out."""
    path = os.path.join(root, "ci", "public-snapshot-exclude.txt")
    if not os.path.isfile(path):
        return set()
    with open(path) as fh:
        return {l.split("#")[0].strip().rstrip("/") for l in fh if l.split("#")[0].strip()}


def public_files(root):
    skip = snapshot_excluded(root)
    for name in sorted(os.listdir(root)):
        if name.endswith(".md") and os.path.isfile(os.path.join(root, name)):
            yield name
    for top, want in (("docs", None), ("ops", (".md",))):
        base = os.path.join(root, top)
        for d, dirs, files in os.walk(base):
            rel = os.path.relpath(d, root)
            dirs[:] = sorted(x for x in dirs if os.path.join(rel, x) not in skip)
            for f in sorted(files):
                ok = f.endswith(want) if want else (f.endswith(SUFFIXES) or f.startswith("_"))
                if os.path.join(rel, f) in skip:  # a single file the snapshot leaves out
                    continue
                if ok and not os.path.islink(os.path.join(d, f)):
                    yield os.path.join(rel, f)


def all_files(root, exclude=()):
    """Full-tree mode: every regular file under root, any type; binary files are skipped by the caller."""
    for d, dirs, files in os.walk(root):
        rel = os.path.relpath(d, root)
        rel = "" if rel == "." else rel
        dirs[:] = sorted(x for x in dirs if x != ".git" and not os.path.islink(os.path.join(d, x))
                         and os.path.join(rel, x) not in exclude)
        for f in sorted(files):
            p = os.path.join(rel, f)
            if p not in exclude and not os.path.islink(os.path.join(d, f)):
                yield p


def read_text(path):
    """Text of a file, or None for a binary one (a NUL byte, or not UTF-8)."""
    with open(path, "rb") as fh:
        data = fh.read()
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def private_commits(git_dir, tokens):
    if not tokens:
        return set()
    toks = sorted(tokens)
    out = subprocess.run(["git", "--git-dir", git_dir, "cat-file", "--batch-check"],
                         input="".join(t + "^{commit}\n" for t in toks), capture_output=True, text=True,
                         check=True).stdout.splitlines()
    return {t for t, o in zip(toks, out) if not o.endswith(("missing", "ambiguous"))}


# --full also checks references assembled from constant strings. No scanned code is executed.
_Q = r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')"""
_LIT = r"(?<![\w\\])(?:[fFrR]{1,2})?" + _Q
_LIT_RE = re.compile(_LIT)
_PY_SEP = r"(?:[ \t]*\+[ \t\n]*|[ \t]+|[ \t]*\n[ \t]*)"
_PY_JOIN = re.compile(_LIT + "(?:" + _PY_SEP + _LIT + ")+")
_CONCAT = re.compile(r"\bconcat!\s*\(([^()]*)\)")
_ASSIGN = re.compile(r"^\s*(?:(?:pub|const|static|let)\s+)*(?:mut\s+)?([A-Za-z_]\w*)(?:\s*:\s*[^=;]+?)?\s*(\+?=)(?!=)\s*(.*?)\s*;?\s*$")
_SIMPLE = re.compile(r"""(?:("(?:\\.|[^"\\\n])*"|'[^'\n]*')|([0-9]+))\s*(?:#.*|//.*)?""")
_FSTRING = re.compile(r"(?<![\w])(?:[fF][rR]?|[rR][fF])(" + _Q + r")")
_ATOM = "(?:" + _LIT + r"|(?<![\w.])[A-Za-z_]\w*)"
_ATOM_RE = re.compile(_ATOM)
_VAR_JOIN = re.compile(_ATOM + r"(?:[ \t]*\+[ \t]*" + _ATOM + ")+")
_FORMAT = re.compile(r"\bformat!\s*\(([^()]*)\)")
_SHELL_CHARS = r"""[^\s"'\x60;&|()<>]"""
_SHELL_PIECE = r"""(?:"[^"\n]*"|'[^'\n]*'|""" + _SHELL_CHARS + "+)"
_SHELL_WORD = re.compile(_SHELL_PIECE + "+")
_SHELL_PART = re.compile(r'''"([^"\n]*)"|'([^'\n]*)'|(''' + _SHELL_CHARS + "+)")
_SHELL_VAR = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")
_SHELL_ASSIGN = re.compile(r"([A-Za-z_]\w*)(\+?=)(.*)")
_BARRIER = "\x01"


def _unquote(s):
    i = 0
    while i < len(s) and s[i] not in "\"'":
        i += 1
    return s[i + 1:-1]


def joined_texts(rel, content):
    """Yield (first line, last line, normalized text) for constant joins in Python, Rust and shell."""
    ext = os.path.splitext(rel)[1]
    first = content.split("\n", 1)[0] if content.startswith("#!") else ""
    if ext == ".py" or (not ext and "python" in first):
        lang = "py"
    elif ext == ".rs":
        lang = "rs"
    elif ext in (".sh", ".bash", ".zsh") or (not ext and re.search(r"(?:/|\s)(?:sh|bash|zsh)\b", first)):
        lang = "sh"
    else:
        return

    if lang == "sh":
        yield from _shell_joins(content)
        return

    lines = content.split("\n")
    starts = [0]
    for m in re.finditer("\n", content):
        starts.append(m.end())

    def context(start, end, value):
        n = bisect_right(starts, start)
        stop = content.find("\n", end)
        suffix = content[end:] if stop < 0 else content[end:stop]
        return n, bisect_right(starts, end), content[starts[n - 1]:start] + value + suffix

    if lang == "py":
        for m in _PY_JOIN.finditer(content):
            parts = [_unquote(p.group(0)) for p in _LIT_RE.finditer(m.group(0))]
            yield context(m.start(), m.end(), '"' + "".join(parts) + '"')
    else:
        for m in _CONCAT.finditer(content):
            body = m.group(1)
            parts = list(_LIT_RE.finditer(body))
            if len(parts) >= 2 and not _LIT_RE.sub("", body).replace(",", "").strip():
                value = "".join(_unquote(p.group(0)) for p in parts)
                yield context(m.start(), m.end(), '"' + value + '"')

    constants = {}
    for n, line in enumerate(lines, 1):
        if "=" in line:
            a = _ASSIGN.match(line)
            if a:
                name, op, rhs = a.groups()
                simple = _SIMPLE.fullmatch(rhs)
                if op == "=" and simple:
                    constants[name] = _unquote(simple.group(1)) if simple.group(1) is not None else simple.group(2)
                else:
                    constants.pop(name, None)

        if lang == "py":
            if "+" in line and constants:
                for m in _VAR_JOIN.finditer(line):
                    atoms = [a.group(0) for a in _ATOM_RE.finditer(m.group(0))]
                    values = []
                    for atom in atoms:
                        if _LIT_RE.fullmatch(atom):
                            values.append(_unquote(atom))
                        elif atom in constants:
                            values.append(constants[atom])
                        else:
                            break
                    else:
                        if any(not _LIT_RE.fullmatch(atom) for atom in atoms) and any(_LIT_RE.fullmatch(atom) for atom in atoms):
                            yield n, n, line[:m.start()] + '"' + "".join(values) + '"' + line[m.end():]
            if "{" in line:
                for m in _FSTRING.finditer(line):
                    value, resolved = _interpolate(_unquote(m.group(0)), constants, None)
                    if resolved:
                        yield n, n, line[:m.start()] + '"' + value + '"' + line[m.end():]
        elif "format!" in line:
            for m in _FORMAT.finditer(line):
                body = m.group(1).lstrip()
                template = _LIT_RE.match(body)
                if not template:
                    continue
                rest = body[template.end():].strip()
                if rest and not rest.startswith(","):
                    continue
                args = [a.strip() for a in rest[1:].split(",")] if rest else []
                value, resolved = _interpolate(_unquote(template.group(0)), constants, args)
                if resolved:
                    yield n, n, line[:m.start()] + '"' + value + '"' + line[m.end():]


def _interpolate(template, constants, args):
    resolved = False
    position = 0

    def field(m):
        nonlocal resolved, position
        key = m.group(1)
        value = None
        if args is not None and (not key or key.isdigit()):
            index = int(key) if key else position
            if not key:
                position += 1
            if index < len(args):
                arg = args[index]
                if _LIT_RE.fullmatch(arg):
                    value = _unquote(arg)
                elif arg.isdigit():
                    value = arg
                else:
                    value = constants.get(arg)
        elif args is None and key.isdigit():
            value = key
        else:
            value = constants.get(key)
        if value is None:
            return _BARRIER
        resolved = True
        return value

    value = re.sub(r"\{\{|\}\}", _BARRIER, template)
    value = re.sub(r"\{\s*([A-Za-z_]\w*|[0-9]*)\s*\}", field, value)
    value = re.sub(r"\{[^{}]*\}", _BARRIER, value)
    return value, resolved


def _shell_joins(content):
    constants = {}
    for n, line in enumerate(content.split("\n"), 1):
        if not any(c in line for c in ("'", '"', "=", "$")) or line.lstrip().startswith("#"):
            continue

        def word(m):
            parts = list(_SHELL_PART.finditer(m.group(0)))
            values = []

            def expand(v):
                name = v.group(1) or v.group(2)
                return constants.get(name, v.group(0))

            for p in parts:
                if p.group(2) is not None:
                    values.append(p.group(2))
                else:
                    text = p.group(1) if p.group(1) is not None else p.group(3)
                    values.append(_SHELL_VAR.sub(expand, text) if constants else text)
            value = "".join(values)
            a = _SHELL_ASSIGN.fullmatch(value)
            if a:
                name, op, rhs = a.groups()
                if re.fullmatch(r"[A-Za-z0-9_#./:@%+\-]*", rhs):
                    if op == "=":
                        constants[name] = rhs
                    elif name in constants:
                        constants[name] += rhs
                else:
                    constants.pop(name, None)
            if len(parts) > 1:
                return value
            return value if "$" in m.group(0) and constants else m.group(0)

        normalized = _SHELL_WORD.sub(word, line)
        if normalized != line:
            yield n, n, normalized


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    ap.add_argument("--git-dir")
    ap.add_argument("--full", action="store_true", help="scan every file of the tree, any type")
    ap.add_argument("--exclude", action="append", default=[], help="with --full: path to leave out (repeat)")
    a = ap.parse_args()
    root = os.path.abspath(a.root)
    git_dir = a.git_dir
    if not git_dir:
        r = subprocess.run(["git", "-C", root, "rev-parse", "--absolute-git-dir"], capture_output=True, text=True)
        git_dir = r.stdout.strip() if r.returncode == 0 else None
    if not git_dir or subprocess.run(["git", "--git-dir", git_dir, "rev-parse", "-q", "--verify", "HEAD^{commit}"],
                                     capture_output=True).returncode != 0:
        print("check-public-ids: no git history to tell private commits; pass --git-dir", file=sys.stderr)
        return 2
    hits, hexes = [], []
    files = all_files(root, {e.rstrip("/") for e in a.exclude}) if a.full else public_files(root)
    for rel in files:
        if rel in ALLOW_FILES:
            continue
        hits += [(rel, 0, "file name: " + kind, txt) for kind, txt in name_hits(rel)]
        text = read_text(os.path.join(root, rel))
        if text is None:
            continue
        content = text if a.full else ""
        first_hit = len(hits)
        first_hex = len(hexes)
        lines = text.split("\n")
        for n, line in enumerate(lines, 1):
            for path, text in ALLOW_TEXT:
                if path in (None, rel):
                    line = line.replace(text, "")
            for kind, rx in (("tracker id", PREFIX), ("issue ref", ISSUE), ("issue ref", WORDREF),
                             ("issue ref", SHORTREF), ("private repo ref", REPOREF), ("private repo", PRIVREPO)):
                for m in rx.finditer(line):
                    hits.append((rel, n, kind, m.group(0)))
            hits += [(rel, n, "ipv4 literal", t) for t in ipv4_hits(rel, line)]
            hits += [(rel, n, "internal host name", t) for t in host_hits(rel, line)]
            for m in HEX.finditer(line):
                t = m.group(0)
                if re.search("[a-f]", t) and re.search("[0-9]", t) and t not in ALLOW_COMMITS:
                    hexes.append((rel, n, t))
        if a.full:
            seen = None
            fixture_lines = content.split("\n") if rel in JOIN_ALLOW else []
            for n, last, line in joined_texts(rel, content):
                if seen is None:
                    seen = {(h[1], h[2], h[3]) for h in hits[first_hit:]}
                    seen_hex = {(h[1], h[2]) for h in hexes[first_hex:]}
                for path, allowed in ALLOW_TEXT:
                    if path in (None, rel):
                        line = line.replace(allowed, "")
                def already(kind, value):
                    return any((i, kind, value) in seen for i in range(n, last + 1))
                for kind, rx in (("tracker id", PREFIX), ("issue ref", ISSUE), ("issue ref", WORDREF),
                                 ("issue ref", SHORTREF), ("private repo ref", REPOREF), ("private repo", PRIVREPO)):
                    for m in rx.finditer(line):
                        key = (n, kind, m.group(0))
                        if rel in JOIN_ALLOW and kind == "issue ref" and n == last:
                            original = fixture_lines[n - 1].strip()
                            if JOIN_ALLOW[rel].get(original) == m.group(0):
                                continue
                        if not already(kind, m.group(0)):
                            hits.append((rel, n, kind, m.group(0)))
                            seen.add(key)
                for kind, finder in (("ipv4 literal", ipv4_hits), ("internal host name", host_hits)):
                    for t in finder(rel, line):
                        key = (n, kind, t)
                        if not already(kind, t):
                            hits.append((rel, n, kind, t))
                            seen.add(key)
                for m in HEX.finditer(line):
                    t = m.group(0)
                    if re.search("[a-f]", t) and re.search("[0-9]", t) and t not in ALLOW_COMMITS and not any((i, t) in seen_hex for i in range(n, last + 1)):
                        hexes.append((rel, n, t))
                        seen_hex.add((n, t))
    priv = private_commits(git_dir, {t for _, _, t in hexes})
    hits += [(rel, n, "private commit", t) for rel, n, t in hexes if t in priv]
    for rel, n, kind, text in sorted(hits):
        print(f"{rel}:{n}: {kind}: {text}")
    if hits:
        print(f"check-public-ids: {len(hits)} hit(s); describe the work in words instead "
              "(allowlist: ci/check-public-ids.py header)", file=sys.stderr)
        return 1
    print("check-public-ids: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
