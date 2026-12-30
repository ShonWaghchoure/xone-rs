"""Mines the sites where xOneRS code silently relies on an invariant: unwrap/expect/panic/unreachable,
asserts, `as` casts, slice indexing, unchecked `+= -= *=`, and 'must/always/never/invariant' comments.
Test exclusions use rustfmt indentation and simple module declarations, without expanding macros.
Usage: python3 verify/mine.py [crates bin ...]  -> a per-crate count table on stdout and the sites in
$XONE_MINE_OUT (default /tmp/xone-invariant-sites.json). docs/assurance/INVENTORY.md ranks what it found."""
import collections
import json
import os
import re
import sys
from pathlib import Path

roots=sys.argv[1:] or ['crates','bin']
pats={
 'unwrap':re.compile(r'\.unwrap\(\)'),
 'expect':re.compile(r'\.expect\('),
 'panic':re.compile(r'\bpanic!\('),
 'unreachable':re.compile(r'\bunreachable!\('),
 'todo':re.compile(r'\b(todo|unimplemented)!\('),
 'debug_assert':re.compile(r'\bdebug_assert(_eq|_ne)?!\('),
 'assert':re.compile(r'(?<!debug_)\bassert(_eq|_ne)?!\('),
 'as_cast':re.compile(r'\bas (u8|u16|u32|u64|usize|i8|i16|i32|i64|u128|i128)\b'),
 'index':re.compile(r'\w\[[^\]\[]*\.\.[^\]]*\]|\w\[\s*\d+\s*\]|\w\[[a-z_]+\]'),
 'arith_unchecked':re.compile(r'\b\w+\s*(\+|-|\*)=\s*\w'),
 'comment_rule':re.compile(r'//.*\b(must|always|never|invariant|Invariant|INVARIANT)\b'),
}
# Only a required test/Kani condition excludes an item. In particular,
# any(test, feature = "...") may be enabled in an ordinary build.
gate = re.compile(r'#\[cfg\(\s*(?:test|kani|all\(\s*test\s*,.*\))\s*\)\]')
module = re.compile(r'(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;')
path_attr = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')


def module_targets(path, name, attrs):
    override = path_attr.search(attrs)
    if override:
        yield Path(os.path.normpath(path.parent / override[1]))
    else:
        base = path.parent if path.name in ('lib.rs', 'main.rs', 'mod.rs') else path.with_suffix('')
        yield base / (name + '.rs')
        yield base / name / 'mod.rs'


def test_modules(files):
    """Follow top-level external mod declarations, retaining shared and unreferenced files."""
    parents = collections.defaultdict(set)
    for path in files:
        attrs = []
        for line in path.read_text(errors='ignore').splitlines():
            while line.startswith('#[') and ']' in line:
                attr, _, line = line.partition(']')
                attrs.append(attr + ']')
                line = line.lstrip()
            if not line.strip() or line.startswith('//'):
                continue
            decl = module.match(line)
            if decl:
                for target in module_targets(path, decl[1], '\n'.join(attrs)):
                    if target in files:
                        # An empty parent set means every declaration was gated.
                        sources = parents[target]
                        if not any(gate.match(a) for a in attrs):
                            sources.add(path)
            attrs.clear()

    # A helper of a test module is also test-only unless some visible
    # parent still imports it. Leave cycles visible when unsure.
    hidden = set()
    while True:
        more = {p for p, sources in parents.items() if sources <= hidden} - hidden
        if not more:
            return hidden
        hidden.update(more)


def visible_lines(lines):
    """Use rustfmt indentation to skip one gated item, keeping original line numbers."""
    indent = 0
    state = None
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if not s:
            continue
        depth = len(line) - len(line.lstrip())
        if state == 'block':
            # Multiline strings in test bodies can start at column zero.
            if depth == indent and re.fullmatch(r'}[;,]?(?:\s*//.*)?', s):
                state = None
            continue
        if state:
            if depth > indent:
                continue
            if depth == indent:
                if state == 'attributes' and s.startswith(('#[', '//', ')]', ']')):
                    continue
                if state == 'attributes' or s.startswith((')', ']', '{', '->')) or s == 'where':
                    state = 'block' if s.split('//', 1)[0].rstrip().endswith('{') else 'signature'
                    continue
            state = None
        marker = gate.match(s)
        if marker:
            indent = depth
            rest = s[marker.end():].split('//', 1)[0].strip()
            state = 'attributes'
            if rest:
                state = 'block' if rest.endswith('{') else 'signature'
            continue
        yield i, line, s


files = {Path(dp) / f for root in roots for dp, dirs, names in os.walk(root)
         if not {'tests', 'target', 'benches'}.intersection(Path(dp).parts)
         for f in names if f.endswith('.rs')}
out = []
for path in sorted(files - test_modules(files)):
    with path.open(errors='ignore') as source:
        for i, line, s in visible_lines(source):
            for k, pattern in pats.items():
                if pattern.search(line):
                    out.append((k, str(path), i, s[:200]))
with open(os.environ.get('XONE_MINE_OUT', '/tmp/xone-invariant-sites.json'), 'w') as output:
    json.dump(out, output)
bycrate=collections.defaultdict(collections.Counter)
for k,p,_,_ in out:
  parts=p.split('/'); c=parts[1] if len(parts)>1 else p
  bycrate[c][k]+=1
ks=list(pats)
print('crate',*ks,sep='\t')
for c,v in sorted(bycrate.items()): print(c,*[v[k] for k in ks],sep='\t')
print('TOTAL',*[sum(v[k] for v in bycrate.values()) for k in ks],sep='\t')
