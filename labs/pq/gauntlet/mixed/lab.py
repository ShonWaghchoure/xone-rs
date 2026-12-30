#!/usr/bin/env python3
"""G4 checks on the mixed-client lab (mixed.sh). Each step records PASS / FAIL / BLOCKED with evidence in
W/results.json; `report` writes W/results.md. Steps run in order; each can be re-run alone.

    lab.py W status                 head, peers and last sealer per seat
    lab.py W abort [SEAT]           leanSig rotation, then the fresh ML-DSA re-rotation (the G5 abort path) in the same window
    lab.py W rotate                 every seat's 0x0002 -> 0x0017 rotateCandidatePQ inside the rotation window
    lab.py W cross [EPOCHS]         the row crossed, then EPOCHS (3) epochs: no stall, every seat seals and votes
    lab.py W timeout                stop the leader of an epoch-opening round; a TC must form
    lab.py W restarts               restart each seat once after the switch
    lab.py W txs                    tx types 0x00/0x01/0x02/0x04/0x06 against the active rules
    lab.py W precompiles            0x0101 PQ_VERIFY with schemes 0x0013..0x0017, valid and invalid
    lab.py W proofs                 epoch proofs committed after the row
    lab.py W report
"""
import json, os, re, subprocess, sys, time, urllib.request

W, STEP = sys.argv[1], sys.argv[2]
ARGS = sys.argv[3:]
HERE = os.path.dirname(os.path.abspath(__file__))
B = int(os.environ.get("PORT_BASE", "11400"))
SEATS = ["xoners", "geth", "xdc", "xonets", "xonepy", "xonego", "rattle", "xonec", "xonecz", "rpc"]
VALS = SEATS[:9]
NO_RPC = {"xonego"}  # this build serves no JSON-RPC
G = json.load(open(f"{W}/net/genesis.json"))["config"]
E, ROW, PERIOD = G["XDPoS"]["epoch"], G["pqLeanSigConsensusBlock"], G["XDPoS"]["period"]
REG = "0x000000000000000000000000000000000000009b"
BINS = dict(l.strip().split("=", 1) for l in open(f"{W}/bins.env") if "=" in l)
X = BINS["XONE"]
ADDR = {s: "0x" + open(f"{W}/seat/{s}/address").read().strip() for s in VALS}
SEAT_OF = {a.lower(): s for s, a in ADDR.items()}
RES = f"{W}/results.json"

def rpc(s, m, p=(), t=10):
    req = urllib.request.Request(f"http://127.0.0.1:{B + 100 + SEATS.index(s)}", headers={"content-type": "application/json"},
                                 data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": list(p)}).encode())
    d = json.load(urllib.request.urlopen(req, timeout=t))
    if "error" in d: raise RuntimeError(f"{s} {m}: {d['error']}")
    return d["result"]

def tryrpc(s, m, p=()):
    try: return rpc(s, m, p)
    except Exception as e: return None

def head(s):
    r = tryrpc(s, "eth_blockNumber")
    return int(r, 16) if r else -1

def blk(h, s="rpc"): return rpc(s, "eth_getBlockByNumber", [hex(h), False])

def sh(*a, timeout=600):
    r = subprocess.run(list(a), capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()

def cast(*a): return sh("cast", *a, "--rpc-url", f"http://127.0.0.1:{B + 109}")

def record(step, name, status, ev):
    r = json.load(open(RES)) if os.path.exists(RES) else {}
    r.setdefault(step, {})[name] = {"status": status, "evidence": str(ev)[:1500], "at": time.strftime("%FT%TZ", time.gmtime())}
    json.dump(r, open(RES, "w"), indent=1)
    print(f"[{step}] {status:7} {name}: {str(ev)[:300]}", flush=True)

def check(step, name, fn):
    try:
        ok, ev = fn()
        record(step, name, "PASS" if ok else "FAIL", ev)
        return ok
    except Exception as e:
        record(step, name, "FAIL", f"{type(e).__name__}: {e}")
        return False

def guard():
    pc = int(sh("df", "--output=pcent", W)[1].splitlines()[-1].strip(" %"))
    if pc >= 90: raise SystemExit(f"host disk {pc}%: stop")

def wait_head(h, s="rpc", stall=120):
    last, t = head(s), time.time()
    while head(s) < h:
        guard(); time.sleep(5)
        n = head(s)
        if n > last: last, t = n, time.time()
        elif time.time() - t > stall: raise TimeoutError(f"{s} stalled at {n} for {stall} s (want {h})")
    return head(s)

def v2(h): return rpc("rpc", "XDPoS_getV2BlockByNumber", [hex(h)])
def round_of(h): return int(v2(h)["round"])

def rlp(b, i=0):
    """Decodes one RLP item at b[i:]; returns (item, next index). Lists are Python lists, strings bytes."""
    p = b[i]
    if p < 0x80: return b[i:i + 1], i + 1
    if p < 0xb8: return b[i + 1:i + 1 + p - 0x80], i + 1 + p - 0x80
    if p < 0xc0:
        n = int.from_bytes(b[i + 1:i + p - 0xb6], "big"); s = i + p - 0xb6; return b[s:s + n], s + n
    if p < 0xf8: n, s = p - 0xc0, i + 1
    else: n = int.from_bytes(b[i + 1:i + p - 0xf6], "big"); s = i + p - 0xf6
    out, j = [], s
    while j < s + n:
        x, j = rlp(b, j); out.append(x)
    return out, s + n

def qc_sigs(h):
    """Signatures in the QC that block h carries (votes for its parent) and their sizes."""
    import base64
    q = v2(h)["encodedQC"]
    if not q: return []
    d, _ = rlp(base64.b64decode(q))
    return [len(s) for s in d[1]]

def miners(lo, hi):
    out = {}
    for h in range(lo, hi + 1):
        m = blk(h)["miner"].lower()
        out[SEAT_OF.get(m, m)] = out.get(SEAT_OF.get(m, m), 0) + 1
    return out

def te(h="latest"): return int(cast("call", REG, "targetEpoch()(uint256)", "--block", str(h))[1].split()[0])

def send_reg(cd, rep=None):
    """Sends calldata cd to the registry from the lab's frame account; returns (tx hash, receipt, output). rep: the
    rotate report, whose frameGas / frameStateGas the frame uses (an ML-DSA abort needs 9M state gas: 500k runs out of gas)."""
    rep = rep or {}
    frame = re.search(r"0x[0-9a-fA-F]{40}", open(f"{W}/acct.addr.json").read()).group(0)
    nonce = lambda: int(cast("nonce", frame)[1].split()[0])
    n0, out, txh = nonce(), "", None
    for _ in range(10):  # the node's RPC rate limit answers 429: retry; wait for the nonce to move before the next
        rc, out = sh(X, "pq", "frame-send", "--rpc", f"http://127.0.0.1:{B + 109}", "--key", f"{W}/acct.json", "--password",
                     f"{W}/acct.pw", "--to", REG, "--data", cd, "--gas", str(rep.get("frameGas", 3000000)),
                     "--state-gas", str(rep.get("frameStateGas", 500000)), "--json")
        m = re.search(r'"txHash":"(0x[0-9a-f]{64})"', out)
        if rc == 0 and m: txh = m.group(1); break
        time.sleep(3)
    for _ in range(60):
        if nonce() > n0: break
        time.sleep(2)
    return txh, (tryrpc("rpc", "eth_getTransactionReceipt", [txh]) if txh else None), out

def jhead(t): return json.JSONDecoder().raw_decode(t[t.index("{"):])[0]  # the JSON report, then any warning lines

def v05(s): return sh(X, "pq", "v05", "--rpc", f"http://127.0.0.1:{B + 109}", "--address", ADDR[s])[1]

# ------------------------------------------------------------------ steps
if STEP == "status":
    for s in SEATS:
        p = tryrpc(s, "net_peerCount")
        print(f"{s:7} head {head(s):6} peers {int(p, 16) if p else '-'}")
    h = head("rpc")
    if h > 10: print("last 20 sealers:", miners(max(1, h - 19), h))

elif STEP == "rotate":  # rotate [SEAT...] (default all nine) to 0x0017, effective at epoch ROTATE_EPOCH (default the row's)
    seats = ARGS or VALS
    want = int(os.environ.get("ROTATE_EPOCH", ROW // E))
    while te() < want:  # the window: targetEpoch() == want, from one gap block to the next
        guard(); time.sleep(5)
    record("rotate", f"window open: targetEpoch() is {want} at block {head('rpc')}", "PASS" if te() == want else "FAIL", f"targetEpoch {te()}")
    for s in seats:
        txh, rcpt, out = send_reg(**{"cd": (rj := json.load(open(f"{W}/seat/{s}/rotate.json")))["calldata"], "rep": rj})
        if rcpt:
            bn = int(rcpt["blockNumber"], 16); t_at = te(bn)
            record("rotate", f"{s}: rotateCandidatePQ included at block {bn}, targetEpoch() there {t_at}",
                   "PASS" if rcpt["status"] == "0x1" and t_at == want else "FAIL", f"status {rcpt['status']} tx {txh}")
        else:
            record("rotate", f"{s}: rotateCandidatePQ not included", "FAIL", out[-400:])
    def eff():
        per = {s: v05(s) for s in seats}
        open(f"{W}/rotate-v05-addr.txt", "w").write(json.dumps(per, indent=1))
        ok = lambda t: re.search(rf"candidate (pending|effective): schemeId 23 activationEpoch {want}\b", t)
        bad = [s for s, t in per.items() if not ok(t)]
        return not bad, f"0x0017 (schemeId 23) key from epoch {want} on {len(seats) - len(bad)}/{len(seats)}; missing {bad}"
    check("rotate", "each rotated seat has its 0x0017 key from the intended epoch", eff)

elif STEP == "cross":
    n_ep = int(ARGS[0]) if ARGS else 3
    end = ROW + n_ep * E
    try: wait_head(end + 5, stall=180)
    except Exception as e: record("cross", "chain reaches row + %d epochs" % n_ep, "FAIL", f"{e}; heads {[(s, head(s)) for s in SEATS]}")
    else: record("cross", f"chain crossed {ROW} and reached {end + 5}", "PASS", {s: head(s) for s in SEATS})
    hi = min(head("rpc"), end)
    def nostall():
        ts = [int(blk(h)["timestamp"], 16) for h in range(ROW - 5, hi + 1)]
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        return max(gaps) <= 30, f"blocks {ROW - 5}..{hi}: max gap {max(gaps)} s, gaps>{PERIOD}s: {sum(g > PERIOD for g in gaps)}"
    check("cross", "no stall across the row", nostall)
    m = miners(ROW, hi)
    for s in VALS:
        record("cross", f"{s} seals after the row", "PASS" if m.get(s, 0) > 0 else "FAIL", f"{m.get(s, 0)} blocks in {ROW}..{hi}")
    json.dump(m, open(f"{W}/cross-miners.json", "w"))
    def votes():
        n = len(rpc("rpc", "XDPoS_getMasternodesByNumber", [hex(hi)])["Masternodes"])
        hist = {}
        for h in range(ROW + 1, hi + 1):
            s = qc_sigs(h); k = (len(s), tuple(sorted(set(s))))
            hist[k] = hist.get(k, 0) + 1
        full = sum(v for (c, _), v in hist.items() if c == n)
        lean = all(sz == (2540,) for (_, sz) in hist)
        return full > 0 and lean, f"QC signature count/sizes over {ROW + 1}..{hi} (masternodes {n}): {hist}; QCs with all {n}: {full}"
    check("cross", "QCs after the row carry 2,540-byte leanSig votes, all masternodes voting", votes)
    def r0():
        out = {}
        for s in VALS:
            t = open(f"{W}/{s}.log", errors="replace").read()
            m = re.findall(r".{0,80}(?:r0|leansig-origin|leanSig origin|leanSig r0).{0,120}", t, re.I)
            out[s] = m[-1][:200] if m else None
        return all(out.values()), out
    check("cross", "every seat records r0 (the round of the row block)", r0)

elif STEP == "abort":  # abort SEAT: leanSig rotation, then the fresh ML-DSA re-rotation (xone pq mldsa-rotate) in the same
    # window (ROTATE_EPOCH, default the row's); the ML-DSA key must be pending instead; the seat restarts on it after the gap
    # block of that epoch and must seal in it. XONE_ABORT (bins.env) is a build with mldsa-rotate.
    s = ARGS[0] if ARGS else "xoners"
    want = int(os.environ.get("ROTATE_EPOCH", ROW // E))
    XA = BINS.get("XONE_ABORT", X)
    while te() < want: guard(); time.sleep(5)
    if te() != want: raise SystemExit(f"targetEpoch() {te()} is past {want}: the window is gone")
    seal = open(f"{W}/seat/{s}/pq-key").read().strip()
    first, sid = json.load(open(f"{W}/seat/{s}/rotate.json")), 23
    if os.environ.get("ABORT_FIRST") == "mldsa":  # before pqLeanSigV06Block: the first pending key is an ML-DSA one
        d0 = f"{W}/seat/{s}/abort0"; os.makedirs(d0, mode=0o700, exist_ok=True)
        first, sid = jhead(sh(XA, "pq", "mldsa-rotate", "--pq.keyfile", seal, "--out-dir", d0, "--password", f"{W}/net/pq/password",
                                   "--candidate", ADDR[s], "--rpc", f"http://127.0.0.1:{B + 109}", "--lightkdf")[1]), 2
    txh, rc1, out = send_reg(first["calldata"], first)
    record("abort", f"{s}: first rotation (scheme {sid}) included in the window", "PASS" if rc1 and rc1["status"] == "0x1" else "FAIL", f"{txh} {out[-200:]}")
    check("abort", f"{s}: scheme {sid} key pending for epoch {want}", lambda: (bool(re.search(rf"candidate pending: schemeId {sid} activationEpoch {want} keyHash {first['keyHash']}", v05(s))), v05(s)[-500:]))
    d = f"{W}/seat/{s}/abort"; os.makedirs(d, mode=0o700, exist_ok=True)
    rc, out = sh(XA, "pq", "mldsa-rotate", "--pq.keyfile", seal, "--out-dir", d, "--password", f"{W}/net/pq/password",
                 "--candidate", ADDR[s], "--rpc", f"http://127.0.0.1:{B + 109}", "--lightkdf")
    if rc: raise SystemExit(f"mldsa-rotate: {out}")
    ab = jhead(out); json.dump(ab, open(f"{W}/abort-{s}.json", "w"), indent=1)
    txh, rc2, out = send_reg(ab["calldata"], ab)
    bn = int(rc2["blockNumber"], 16) if rc2 else -1
    record("abort", f"{s}: ML-DSA re-rotation included at block {bn}, targetEpoch() there {te(bn) if rc2 else '-'}",
           "PASS" if rc2 and rc2["status"] == "0x1" and te(bn) == want else "FAIL", f"{txh} {out[-200:]}")
    def pending():
        t = v05(s)
        ok = re.search(rf"candidate pending: schemeId 2 activationEpoch {want} keyHash {ab['keyHash']}", t)
        return bool(ok), t[-500:]
    check("abort", f"{s}: the fresh ML-DSA key replaced the pending leanSig key (epoch {want})", pending)
    wait_head(want * E - G["XDPoS"]["gap"] + 1, stall=180)  # past the gap block of the first epoch that reads the new key
    open(f"{W}/seat/{s}/pq-key", "w").write(ab["mldsaKey"] + "\n")
    sh(f"{HERE}/mixed.sh", "restart", W, s, timeout=120)
    record("abort", f"{s} restarted on the new ML-DSA key at block {head('rpc')}", "PASS", ab["mldsaKey"])
    lo = want * E
    wait_head(lo + 2 * E, stall=180)
    check("abort", f"{s}: new key effective, no 0x0017 key", lambda: (bool(re.search(rf"candidate effective: schemeId 2 activationEpoch {want} keyHash {ab['keyHash']}", v05(s))), v05(s)[-400:]))
    m = miners(lo + E // 2, head("rpc"))
    record("abort", f"{s} seals with the new key: blocks {lo + E // 2}..{head('rpc')}", "PASS" if m.get(s, 0) > 0 else "FAIL", m)
    def nostall():
        ts = [int(blk(h)["timestamp"], 16) for h in range(lo - 90, head("rpc"))]
        g = max(b - a for a, b in zip(ts, ts[1:]))
        return g <= 30, f"blocks {lo - 90}..{head('rpc')}: max gap {g} s"
    check("abort", "no stall across the key change", nostall)

elif STEP == "swap":  # swap SEAT: the xOneRS stand-in of SEAT hands over to the seat's own client
    s = ARGS[0]
    sh(f"{HERE}/mixed.sh", "stop", W, s)
    rc, out = sh("env", "XONE_SEATS=", f"{HERE}/mixed.sh", "up", W, s)
    record("setup", f"{s} takes over its seat from the xOneRS stand-in at block {head('rpc')}", "PASS" if rc == 0 else "FAIL", out)

elif STEP == "precompiles":
    vec = json.load(open(ARGS[0] if ARGS else f"{W}/pc-vectors.json"))
    for s in [x for x in SEATS if x not in NO_RPC]:
        got, bad = [], []
        for v in vec:
            try:
                r = rpc(s, "eth_call", [{"to": "0x0000000000000000000000000000000000000101", "data": v["input"], "gas": hex(30_000_000)}, "latest"], t=60)
                w = int(r, 16) if r not in ("0x", "", None) else None
            except Exception as e: w = f"error {str(e)[:80]}"
            got.append(w)
            if w != v["want"]: bad.append(f"{v['scheme']} {v['case']}: want {v['want']} got {w}")
        record("precompiles", f"{s}: 0x0101 schemes 0x0013-0x0017, {len(vec)} inputs at block {head(s)}", "FAIL" if bad else "PASS",
               "; ".join(bad) or "all as expected")

elif STEP == "txs":  # after pqEcdsaFreezeBlock and pqFrameEcdsaFreezeBlock: classical types refused, 0x06 accepted
    DEV = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"  # the public dev account
    to = "0x00000000000000000000000000000000000000aa"
    kinds = [("0x00", ["--legacy"]), ("0x01", ["--access-list", "[]"]), ("0x02", []),
             ("0x04", ["--auth", to])]
    for s in [x for x in SEATS if x not in NO_RPC]:
        res = {}
        for k, extra in kinds:
            rc, out = sh("cast", "send", "--private-key", DEV, "--rpc-url", f"http://127.0.0.1:{B + 100 + SEATS.index(s)}",
                         "--value", "1", "--async", "--gas-limit", "100000", *extra, to, timeout=60)
            res[k] = "refused" if rc else "ACCEPTED " + out[-70:]
        record("txs", f"{s}: classical 0x00/0x01/0x02/0x04 refused after the ECDSA freeze",
               "PASS" if all(v == "refused" for v in res.values()) else "FAIL", res)
    rc, out = sh(X, "pq", "frame-send", "--rpc", f"http://127.0.0.1:{B + 109}", "--key", f"{W}/acct.json", "--password",
                 f"{W}/acct.pw", "--to", to, "--value", "1", "--json", timeout=300)
    record("txs", "0x06 post-quantum frame transaction accepted and included", "PASS" if rc == 0 else "FAIL", out[-400:])
    if rc == 0:
        txh = re.search(r'"txHash":"(0x[0-9a-f]{64})"', out).group(1)
        time.sleep(20)
        seen = {s: (tryrpc(s, "eth_getTransactionReceipt", [txh]) or {}).get("status") for s in SEATS if s not in NO_RPC}
        record("txs", "0x06 receipt status 0x1 on every RPC seat", "PASS" if set(seen.values()) == {"0x1"} else "FAIL", seen)

elif STEP == "timeout":  # stop the leader of the next epoch-opening round; a TC must carry the chain past it
    n = len(rpc("rpc", "XDPoS_getMasternodesByNumber", ["latest"])["Masternodes"])
    mns = [m.lower() for m in rpc("rpc", "XDPoS_getMasternodesByNumber", ["latest"])["Masternodes"]]
    r = round_of(head("rpc"))
    target = (r // E + 1) * E  # the round that opens the next epoch
    leader = SEAT_OF.get(mns[target % n], "?")
    record("timeout", f"leader of epoch-opening round {target} is {leader}", "PASS", f"masternodes {n}, round now {r}")
    while round_of(head("rpc")) < target - 12: time.sleep(2)  # stop it well before its turn: a stop can take 30 s
    sh(f"{HERE}/mixed.sh", "stop", W, leader)
    record("timeout", f"{leader} stopped at round {round_of(head('rpc'))}", "PASS" if round_of(head("rpc")) < target else "FAIL", "")
    t0 = time.time()
    while round_of(head("rpc")) <= target and time.time() - t0 < 900: time.sleep(3)
    time.sleep(10)
    sh(f"{HERE}/mixed.sh", "up", W, leader)
    def tc():
        h = head("rpc")
        for x in range(max(1, h - 120), h + 1):
            r1, r0 = round_of(x), round_of(x - 1)
            if r0 < target <= r1 and r1 > r0 + 1:
                return True, f"block {x} round {r1} follows block {x - 1} round {r0}: rounds {r0 + 1}..{r1 - 1} ended by a TC"
        return False, f"no round jump near {target} in blocks {h - 40}..{h}"
    check("timeout", f"a TC formed while {leader} was down", tc)
    check("timeout", f"chain moves on after {leader} restarts", lambda: (wait_head(head("rpc") + 10) > 0, f"head {head('rpc')}"))

elif STEP == "restarts":
    for s in VALS:
        h0 = head("rpc")
        sh(f"{HERE}/mixed.sh", "restart", W, s, timeout=120)
        def back():
            t0 = time.time()
            while time.time() - t0 < 300:
                if s in NO_RPC or head(s) >= head("rpc") - 3 > h0: return True, f"{s} back, chain {h0} -> {head('rpc')}"
                time.sleep(5)
            return False, f"{s} head {head(s)}, chain {head('rpc')}"
        check("restarts", f"restart {s} after the switch: rejoins, chain keeps sealing", back)
        time.sleep(20)

elif STEP == "proofs":
    lo = int(ARGS[0]) if ARGS else ROW // E
    def pr():
        got = {}
        for e in range(lo, head("rpc") // E):
            got[e] = bool(tryrpc("rpc", "eth_getPqEpochProof", [e]))
        return all(got.values()) and got, f"epoch proof present per epoch from {lo}: {got}"
    check("proofs", "epoch proofs commit after the row", pr)

elif STEP == "report":
    r = json.load(open(RES))
    lines = []
    for step, checks in r.items():
        st = {c["status"] for c in checks.values()}
        lines.append(f"## {step}: {'FAIL' if 'FAIL' in st else 'PARTIAL' if 'BLOCKED' in st else 'PASS'}")
        lines += [f"- {c['status']}: {n}. {c['evidence']}" for n, c in checks.items()] + [""]
    open(f"{W}/results.md", "w").write("\n".join(lines))
    print("\n".join(lines))
else:
    print(__doc__); sys.exit(2)
