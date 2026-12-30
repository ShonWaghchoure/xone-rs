#!/usr/bin/env python3
"""Compare packages, versions, unsafe counts, FFI flags, build scope and dependency paths with a fresh
`ci/unsafe-audit.sh` run. Leave the owner review column to reviewers.
  python3 -I ci/unsafe-audit-drift.py FRESH.md COMMITTED.md
"""
import sys

def rows(path):
    out = {}
    summary = None
    for line in open(path, encoding="utf-8"):
        if line.startswith("Packages:"):
            summary = line.strip()
        c = [x.strip() for x in line.split("|")]
        if len(c) > 6 and c[1] not in ("crate", "---") and not c[1].startswith("-"):
            key = (c[1], c[2])
            if key in out:
                sys.exit(f"duplicate unsafe audit row in {path}: {key}")
            out[key] = (c[3], c[4], c[5])
    if not out or not summary:
        sys.exit(f"missing unsafe audit summary or rows in {path}")
    return summary, out

fresh_summary, fresh = rows(sys.argv[1])
kept_summary, kept = rows(sys.argv[2])
bad = [f"new or changed: {k} {v}" for k, v in fresh.items() if kept.get(k) != v]
bad += [f"gone: {k}" for k in kept if k not in fresh]
if fresh_summary != kept_summary:
    bad.append(f"expected {fresh_summary}")
for b in bad:
    print("UNSAFE AUDIT DRIFT", b, file=sys.stderr)
if bad:
    print("refresh docs/assurance/unsafe-ffi-audit.md with ci/unsafe-audit.sh (keep owner-review marks)", file=sys.stderr)
    sys.exit(1)
print(f"unsafe-audit: {len(fresh)} rows match")
