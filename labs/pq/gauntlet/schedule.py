#!/usr/bin/env python3
"""Rewrites the genesis of a `network init --pq --pq-v05` chain into the early all-forks schedule.

    schedule.py NETDIR PERIOD

The generator's ladder (epoch 900, rows to 8100) is divided by 10 (epoch 90, gap 45, rows 180..810, the schedule of
chain 5150), the v0.5 PQRegistry slot 0 follows, and the v0.6 rows are added after Stage 4. Writes NETDIR/genesis.json
(the nodes run on it alone, without --chainspec: every row is in its `config`) and NETDIR/schedule.json (the rows).
Local loopback devnet only; never run against a live chain's files.
"""
import json, sys, time

net, period = sys.argv[1], int(sys.argv[2])
E = 90
p = f"{net}/genesis.json"
g = json.load(open(p))
c = g["config"]
assert c["chainId"] not in (50, 51, 5051, 5150), "local chain id only"
for k, v in list(c.items()):
    if k.endswith("Block") and isinstance(v, int) and v >= 100:
        c[k] = v // 10
c["pqV05EquivocationPolicy"]["activationBlock"] //= 10
x = c["XDPoS"]
x.update(epoch=E, gap=E // 2, rewardCheckpoint=E)
x["v2"]["switchBlock"] = E
x["v2"]["allConfigs"] = {str(int(k) // 10): dict(v, switchRound=int(k) // 10) for k, v in x["v2"]["allConfigs"].items()}
# v0.5 PQRegistry slot 0: epochLen | gapLen << 64 | freezeBlock << 128 | deadline1Block << 192
slot = "0x" + "00" * 32
st = g["alloc"]["000000000000000000000000000000000000009b"]["storage"]
st[slot] = "0x%064x" % (E | (E // 2) << 64 | c["pqV05Stage3Block"] << 128 | c["pqConsensusBlock"] << 192)
# the v0.6 rows, all after Stage 4 (810) on epoch switches, one per epoch pair so each can be seen alone
rows = {
    "pqV06SidecarBlock": 900,           # Extra v3, sidecars, EpochProofHash (T1, T2, T3, T6)
    "pqMeasuredGasBlock": 990,          # T4
    "pqExtendedMeasuredGasBlock": 1080, # T4
    "pqEcdsaFreezeBlock": 1170,         # T4: block-level freeze
    "pqFrameEcdsaFreezeBlock": 1170,
    "pqV06SealProofBlock": 1260,        # seal proofs (row A)
    "pqLeanSigV06Block": 1440,          # leanSig 0x0017 precompile row (row B); consensus switch is a separate row
}
assert all(v % E == 0 for v in rows.values())
c.update(rows)
# Bogota is a time row: the block of 1,000 plus a minute of start-up
c["bogotaTime"] = int(time.time()) + 1000 * period + 60
json.dump(g, open(p, "w"), indent=1)
json.dump({k: v for k, v in c.items() if k.startswith("pq") or k in ("bogotaTime", "cancunBlock", "pragueBlock", "osakaBlock", "amsterdamBlock", "eip1559Block")},
          open(f"{net}/schedule.json", "w"), indent=1, sort_keys=True)
print(open(f"{net}/schedule.json").read())
