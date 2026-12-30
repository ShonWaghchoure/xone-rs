#!/usr/bin/env python3
"""Required local gate: scan the release export with ci/check-public-ids.py --full.

Builds the public export from the tracked files of the working tree, leaves out the paths named in
ci/public-snapshot-exclude.txt and the fixed private paths the release snapshot drops, and runs the
full public-id check on that copy. Writes nothing into the repository.
Usage: check-public-export.py [--root DIR]
"""
import argparse, fnmatch, os, re, shutil, subprocess, sys, tempfile

FIXED = (
    "docs/plans",
    "conformance/hive/results",
    "conformance/eest/eest-v0210.txt",
    "ci/check-commits.exceptions",
    ".audit",
    ".cursor",
    ".gap-audit",
    ".rsi-run",
    "docs/prompts",
    "labs/pq/profile-smoke",
    "labs/pq/eip8483-reg",
    "bin/xone/src/cmd/pq_profile_audit.rs",
    "fuzz/fuzz_targets/pq_profile_diff.rs",
    "conformance/eest/*.txt",
    "bench/report/hive-2026-11-28",
    "bench/report/xbench-2026-11-28",
    "conformance/vectors/rpc/net2040/admin_peers.jsonl",
    "labs/pq/testdata/acvp-fips203",
    "labs/pq/testdata/acvp-fips204",
    "labs/pq/testdata/acvp-fips205",
    "labs/pq/tests/acvp_mlkem.rs",
    "labs/pq/tests/acvp_mldsa.rs",
    "labs/pq/tests/digest_options.rs",
    "labs/pq/tests/slh_dsa_acvp.rs",
    "labs/pq/tests/reserved_id_vectors.rs",
)
# The remaining private dot directory is named in ci/public-snapshot-exclude.txt.
PRIVATE_DIRS = ()


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, *args])


def matcher(pattern):
    base = pattern.rstrip("/")
    if not base or base.startswith("/") or ".." in base.split("/"):
        raise ValueError(f"bad exclude entry: {pattern!r}")
    rx = re.compile("^" + "[^/]*".join(re.escape(p) for p in base.split("*")) + "$")
    return rx


def exclusions(root):
    path = os.path.join(root, "ci", "public-snapshot-exclude.txt")
    with open(path, encoding="utf-8") as fh:
        listed = []
        for line in fh:
            line = re.sub(r"\s+#.*$", "", line).strip()
            if line and not line.startswith("#"):
                listed.append(line)
    return [matcher(p) for p in [*listed, *FIXED, *PRIVATE_DIRS]]


def excluded(rel, patterns):
    base = os.path.basename(rel)
    if fnmatch.fnmatchcase(base, "up*.sh"):
        return True
    if re.search(r"(known[-_]?exceptions|commit[-_]?exceptions|check-commits[^/]*(?:private|local|exceptions))", rel) and rel.startswith("ci/"):
        return True
    parts = rel.split("/")
    for i in range(1, len(parts) + 1):
        prefix = "/".join(parts[:i])
        if any(p.match(prefix) for p in patterns):
            return True
    return False


def build_export(root, dest):
    patterns = exclusions(root)
    files = git(root, "ls-files", "-z", "--cached").decode().split("\0")
    count = 0
    for rel in sorted(set(f for f in files if f)):
        src = os.path.join(root, rel)
        if excluded(rel, patterns) or os.path.islink(src) or not os.path.isfile(src):
            continue
        out = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        shutil.copyfile(src, out)
        count += 1
    return count


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=os.path.dirname(here))
    a = ap.parse_args()
    root = os.path.abspath(a.root)
    try:
        git_dir = git(root, "rev-parse", "--absolute-git-dir").decode().strip()
        with tempfile.TemporaryDirectory(prefix="xone-public-export-") as dest:
            count = build_export(root, dest)
            if count == 0:
                raise ValueError("the release export is empty")
            print(f"check-public-export: {count} files in the release export", flush=True)
            r = subprocess.run([sys.executable, "-I", os.path.join(here, "check-public-ids.py"),
                                "--full", "--root", dest, "--git-dir", git_dir])
            if r.returncode:
                print("check-public-export: FAIL", file=sys.stderr)
                return r.returncode
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"check-public-export: FAIL: {e}", file=sys.stderr)
        return 2
    print("check-public-export: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
