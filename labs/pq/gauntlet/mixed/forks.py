#!/usr/bin/env python3
"""Rewrites NETDIR/forks.json to the schedule of NETDIR/genesis.json (after ../schedule.py and rows.py).

    forks.py NETDIR GENESIS_HASH STATE_ROOT

xOneGo and xOneRattle read the base rows, XDPoS and V2 configs from this table (xOneGo also the foundation wallet
rows); the pq* rows stay in the genesis config. Values here must equal the genesis ones (the schedule read-back lesson).
"""
import json, sys

net, gh, sr = sys.argv[1:4]
g = json.load(open(f"{net}/genesis.json"))["config"]
f = json.load(open(f"{net}/forks.json"))
(name, n), = f["networks"].items()
for k, v in n["blocks"].items():
    if k in g: n["blocks"][k] = str(g[k])
    else: assert v is None, f"{k}={v} is in the table but not the genesis"
n["blocks"]["tipFoundationWalletBlock"] = str(g["tipFoundationWalletBlock"])
n["effective"] = {k: (str(int(v) // 10) if v is not None and int(v) >= 100 else v) for k, v in n["effective"].items()}
x, gx = n["xdpos"], g["XDPoS"]
as_old = lambda old, v: str(v) if isinstance(old, str) else v  # keep the table's own types (xOneGo wants strings)
for k in ("epoch", "gap", "rewardCheckpoint"): x[k] = as_old(x.get(k), gx[k])
x["newFoundationWalletAddr"] = gx["newFoundationWalletAddr"]
x["v2"]["switchBlock"] = as_old(x["v2"]["switchBlock"], gx["v2"]["switchBlock"])
old = x["v2"]["allConfigs"]  # the generator's table entries keep their nested fields; scalars follow the genesis
x["v2"]["allConfigs"] = {k: {**old["0" if k == "0" else max(old, key=int)], **{a: b for a, b in v.items() if not isinstance(b, dict)}}
                         for k, v in gx["v2"]["allConfigs"].items()}
n["genesis"] = {"hash": gh, "stateRoot": sr}
json.dump(f, open(f"{net}/forks.json", "w"), indent=1)
print(f"forks.json {name}: genesis {gh}")
