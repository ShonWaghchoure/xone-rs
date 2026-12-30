#!/usr/bin/env python3
"""Adds the 5150 rows the early all-forks schedule (../schedule.py) lacks, for the G4 mixed-client lab.

    rows.py NETDIR FRAME_ADDR LEAN_ROW

On top of schedule.py's early ladder (epoch 90): the foundation-wallet rows (frame ECDSA freeze, foundation wallet moved to a
post-quantum frame account), the devnet treasury funding row that pays that account (as 5150 block 61,200), the
v0.5 equivocation key retirement, and pqLeanSigConsensusBlock. Rewrites NETDIR/genesis.json and schedule.json.
Local loopback devnet only.
"""
import json, sys

net, frame, lean = sys.argv[1], sys.argv[2].lower(), int(sys.argv[3])
E, R6987 = 90, 1530
p = f"{net}/genesis.json"
g = json.load(open(p))
c = g["config"]
assert c["chainId"] not in (50, 51, 5051, 5150), "local chain id only"
assert c["XDPoS"]["epoch"] == E and lean % E == 0 and lean > R6987 + 2 * E, "run schedule.py first; row on an epoch"
treasury = next(a for a, v in g["alloc"].items() if a.startswith("7e7e"))
c.update(pqFrameEcdsaFreezeBlock=R6987, tipFoundationWalletBlock=R6987, pqLeanSigConsensusBlock=lean,
         pqDevnetTreasuryFunds=[{"block": 135, "from": "0x" + treasury, "to": frame, "amount": str(10**6 * 10**18)}])
c["XDPoS"]["newFoundationWalletAddr"] = frame
c.pop("pqGapCommitSpecEpochBlock", None)  # not a 5150 row; go-ethereum refuses the unknown key
c["pqV05EquivocationPolicy"]["retireKey"] = True
# 5150's third V2 config: minimumSigningTx 3 from round 450 (30 would penalise every seat of a 90-block epoch)
ac = c["XDPoS"]["v2"]["allConfigs"]
ac["450"] = dict(ac["180"], switchRound=450, minimumSigningTx=3)
json.dump(g, open(p, "w"), indent=1)
s = {k: v for k, v in c.items() if k.startswith(("pq", "tip", "bogota")) or k in ("cancunBlock", "pragueBlock", "osakaBlock", "eip1559Block")}
s["XDPoS"] = {k: v for k, v in c["XDPoS"].items() if k != "v2"} | {"v2.switchBlock": c["XDPoS"]["v2"]["switchBlock"]}
json.dump(s, open(f"{net}/schedule.json", "w"), indent=1, sort_keys=True)
print(json.dumps({k: s[k] for k in ("pqV06SealProofBlock", "pqLeanSigV06Block", "pqFrameEcdsaFreezeBlock", "pqLeanSigConsensusBlock")}))
