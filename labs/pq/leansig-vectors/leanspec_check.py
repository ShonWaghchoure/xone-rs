"""Second implementation: verify the leanSig 0x0017 vectors with leanSpec PROD_CONFIG.

Run from a leanSpec checkout at 657c740f (`uv sync`): .venv/bin/python leanspec_check.py <vectors.json>
"""
import json, sys
from lean_spec.spec.crypto.xmss.constants import PROD_CONFIG
from lean_spec.spec.crypto.xmss.containers import PublicKey, Signature
from lean_spec.spec.crypto.xmss.interface import PROD_SIGNATURE_SCHEME as S
from lean_spec.spec.forks.lstar.slot import Slot
from lean_spec.spec.ssz_types import Bytes32

d = json.load(open(sys.argv[1]))
pk = PublicKey.decode_bytes(bytes.fromhex(d["public_key"]))
assert PROD_CONFIG.SIGNATURE_LENGTH_BYTES == 2536, PROD_CONFIG.SIGNATURE_LENGTH_BYTES
assert len(pk.encode_bytes()) == 52
for v in d["vectors"] + d["consensus"]:
    raw = bytes.fromhex(v["signature"])
    assert len(raw) == PROD_CONFIG.SIGNATURE_LENGTH_BYTES
    sig = Signature.decode_bytes(raw)
    assert sig.encode_bytes() == raw
    msg = Bytes32(bytes.fromhex(v["message"]))
    ok = S.verify(pk, Slot(v["leaf"]), msg, sig)
    bad = bytearray(raw); bad[100] ^= 1
    try:
        tampered = S.verify(pk, Slot(v["leaf"]), msg, Signature.decode_bytes(bytes(bad)))
    except Exception:
        tampered = False
    wrong_leaf = S.verify(pk, Slot(v["leaf"] + 1), msg, sig)
    print(v["leaf"], ok, tampered, wrong_leaf)
    assert ok and not tampered and not wrong_leaf
for c in d["consensus"]:
    assert c["leaf"] == 1 + 3 * (c["round"] - c["activation_round"]) + c["msg_type"]
print("leanSpec 657c740f PROD_CONFIG: all vectors verify; tampered and wrong-leaf refuse")
