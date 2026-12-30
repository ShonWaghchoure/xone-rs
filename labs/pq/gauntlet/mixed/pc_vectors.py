#!/usr/bin/env python3
"""Inputs for the 0x0101 PQ_VERIFY check of the G4 lab: abi.encode(uint256 scheme, bytes pk, bytes msg, bytes sig).

    pc_vectors.py REPO OUT.json      (run with a Python that has `slh-dsa`, e.g. a lab venv)

Per scheme 0x0013..0x0017: one valid input (expect word 1) and one with a flipped signature byte (expect 0); plus
one wrong-length key (expect 0). SLH-DSA-SHAKE sets are signed here (pure, empty context, FIPS 205); 0x0016 is the
upstream leanXMSS-160 KAT and 0x0017 the leanSig KAT already pinned in crates/xone-evm/tests.
"""
import json, re, sys
from slhdsa import KeyPair, shake_192f, shake_256s, shake_256f

repo, out = sys.argv[1], sys.argv[2]
def enc(sid, pk, msg, sig):
    w = lambda n: n.to_bytes(32, "big")
    def b(x): return w(len(x)) + x + b"\0" * (-len(x) % 32)
    pad = lambda n: 32 + -(-n // 32) * 32
    o1 = 128; o2 = o1 + pad(len(pk)); o3 = o2 + pad(len(msg))
    return "0x" + (w(sid) + w(o1) + w(o2) + w(o3) + b(pk) + b(msg) + b(sig)).hex()
def flip(s): return s[:-1] + bytes([s[-1] ^ 1])

msg = bytes(range(32))
vec = []
for sid, par in [(0x13, shake_192f), (0x14, shake_256s), (0x15, shake_256f)]:
    kp = KeyPair.gen(par); pk = kp.pub.digest(); sig = kp.sign_pure(msg)
    vec += [(sid, "valid", enc(sid, pk, msg, sig), 1), (sid, "flipped signature", enc(sid, pk, msg, flip(sig)), 0)]
t = open(f"{repo}/crates/xone-evm/tests/pq_verify_0101_extended.rs").read()
k16 = re.search(r"0x0016\) upstream KAT.*?decode\(\s*\"([0-9a-f]+)\".*?decode\(\"([0-9a-f]+)\"\)", t, re.S)
pk, sig = bytes.fromhex(k16.group(1)), bytes.fromhex(k16.group(2))
m40 = bytes((7 * i + 3) & 0xff for i in range(40))
vec += [(0x16, "valid (upstream KAT)", enc(0x16, pk, m40, sig), 1), (0x16, "flipped signature", enc(0x16, pk, m40, flip(sig)), 0)]
j = json.load(open(f"{repo}/crates/xone-evm/tests/vectors/leansig_0017.json"))
pk = bytes.fromhex(j["public_key"]); v = j["vectors"][0]
m, s = bytes.fromhex(v["message"]), int(v["leaf"]).to_bytes(4, "little") + bytes.fromhex(v["signature"])  # wire: leaf_le4 || ssz
vec += [(0x17, "valid (leanSig KAT)", enc(0x17, pk, m, s), 1), (0x17, "flipped signature", enc(0x17, pk, m, flip(s)), 0),
        (0x17, "51-byte key", enc(0x17, pk[:-1], m, s), 0)]
json.dump([{"scheme": f"0x{a:04x}", "case": b, "input": c, "want": d} for a, b, c, d in vec], open(out, "w"))
print(f"{len(vec)} inputs -> {out}")
