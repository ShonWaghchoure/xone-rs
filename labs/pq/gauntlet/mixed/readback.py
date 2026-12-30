#!/usr/bin/env python3
"""Reads back the schedule every running seat actually uses and compares it with the genesis (the schedule read-back lesson:
checkconfig is not enough).

    readback.py W [SEAT...]

Sources, per seat: the start-up log (each client prints its rows: xOneGo, xOneRattle, xOneC/CZ, xOnePy, xOneTS),
the RPC (admin_nodeInfo eth.config on the go-ethereum family, XDPoS_getPqSchedule where served) and, for xOneRS,
the chain marker <datadir>/xone-chain.json. A row is OK when one source names it with the genesis value, WRONG when
a source names another value, UNSEEN when no source names it. Writes W/readback.json; exit 1 on any WRONG.
"""
import json, os, re, sys, urllib.request

W = sys.argv[1]
B = int(os.environ.get("PORT_BASE", "11400"))
SEATS = ["xoners", "geth", "xdc", "xonets", "xonepy", "xonego", "rattle", "xonec", "xonecz", "rpc"]
g = json.load(open(f"{W}/net/genesis.json"))["config"]
ROWS = {k: g[k] for k in ("pqLeanSigConsensusBlock", "pqLeanSigV06Block", "pqV06SealProofBlock", "pqV06SidecarBlock",
                          "pqEcdsaFreezeBlock", "pqFrameEcdsaFreezeBlock", "tipFoundationWalletBlock")}
ROWS["newFoundationWalletAddr"] = g["XDPoS"]["newFoundationWalletAddr"].lower()
ROWS["epoch"], ROWS["gap"] = g["XDPoS"]["epoch"], g["XDPoS"]["gap"]
MARKER = {"pqLeanSigConsensusBlock": "xone.pq_leansig_consensus_block", "pqLeanSigV06Block": "xone.pq_leansig_v06_block",
          "pqV06SealProofBlock": "xone.pq_v06_seal_proof_block", "pqV06SidecarBlock": "xone.pq_v06_sidecar_block",
          "pqEcdsaFreezeBlock": "xone.pq_ecdsa_freeze_block", "pqFrameEcdsaFreezeBlock": "xone.pq_frame_ecdsa_freeze_block",
          "tipFoundationWalletBlock": "fork.tip_foundation_wallet", "newFoundationWalletAddr": "xdpos.newFoundationWallet",
          "epoch": "xdpos.epoch", "gap": "xdpos.gap"}

def rpc(i, m, p=()):
    req = urllib.request.Request(f"http://127.0.0.1:{B + 100 + i}", headers={"content-type": "application/json"},
                                 data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": list(p)}).encode())
    try: return json.load(urllib.request.urlopen(req, timeout=5)).get("result")
    except Exception: return None

def flat(o, out):
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(v, (dict, list)): flat(v, out)
            else: out.setdefault(k, []).append(v)
    elif isinstance(o, list):
        for v in o: flat(v, out)
    return out

def norm(v):
    if isinstance(v, str):
        v = v.strip().lower()
        if re.fullmatch(r"0x[0-9a-f]{40}", v): return v
        if re.fullmatch(r"0x[0-9a-f]+", v): return int(v, 16)
        if v.isdigit(): return int(v)
    return v

def seen(s, i):
    found = {}  # row -> {source: value}
    def put(k, src, v):
        if k in ROWS: found.setdefault(k, {})[src] = norm(v)
    for m in ("admin_nodeInfo", "XDPoS_getPqSchedule", "xdc_pqSchedule"):
        r = rpc(i, m)
        if r: [put(k, m, v[-1]) for k, v in flat(r, {}).items()]
    if s in ("xoners", "rpc"):
        p = f"{W}/seat/{s}/data/xone-chain.json"
        if os.path.exists(p):
            sch = json.load(open(p))["schedule"]
            for k, mk in MARKER.items():
                if mk in sch: put(k, "chain marker", sch[mk]["value"])
    log = f"{W}/{s}.log"
    if os.path.exists(log):
        t = open(log, errors="replace").read()[:4_000_000]
        for k in ROWS:
            if k in ("epoch", "gap"): continue  # a log line "epoch 3" is a runtime value, not the config
            for m in re.finditer(re.escape(k) + r"\W{0,3}(0x[0-9a-fA-F]{40}|\d+|never|none|null)", t):
                put(k, "log", m.group(1))
    return found

out, bad = {}, False
for s in (sys.argv[2:] or SEATS):
    f = seen(s, SEATS.index(s))
    row = {}
    for k, want in ROWS.items():
        vals = f.get(k, {})
        st = "UNSEEN" if not vals else "OK" if all(v == want for v in vals.values()) else "WRONG"
        bad |= st == "WRONG"
        row[k] = {"want": want, "status": st, "seen": vals}
    out[s] = row
    miss = " ".join(f"{k}={v['status']}" for k, v in row.items() if v["status"] != "OK")
    print(f"{s:7} {miss or 'all OK'}")
    for k, v in row.items():
        if v["status"] == "WRONG": print(f"   {k}: want {v['want']} seen {v['seen']}")
json.dump(out, open(f"{W}/readback.json", "w"), indent=1, default=str)
sys.exit(1 if bad else 0)
