#!/usr/bin/env python3
"""The cases of the chain 5150 early all-forks gauntlet. Run by gauntlet.sh; records WORKDIR/results.json and results.md.

    cases.py WORKDIR PORT_BASE PERIOD GAUNTLET_DIR

Each check is PASS, FAIL or BLOCKED (with the open issue it waits for; never a faked pass). A case is FAIL if any
check failed, else PARTIAL if any check is BLOCKED, else PASS. Exit code 1 if any case failed.
"""
import glob, json, urllib.error, os, re, subprocess, sys, time, urllib.request

W, B, PERIOD, HERE = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
SOAK = int(os.environ.get("SOAK_EPOCHS", "10"))
CAP_MB = int(os.environ.get("CAP_GB", "10")) * 1024
E, SIDECAR, FREEZE, SEAL, LEAN = 90, 900, 1170, 1260, 1440
NODES = ["node1", "node2", "node3", "node4", "rpc"]
PORT = {"node1": 0, "node2": 1, "node3": 2, "node4": 3, "rpc": 4, "joiner": 5}
X = f"{W}/xone"
R = {}  # case -> {"title":..., "checks": [[name, status, evidence]]}

def rpc(n, method, params=None, t=10):
    req = urllib.request.Request(f"http://127.0.0.1:{B + 100 + PORT[n]}", method="POST",
        headers={"content-type": "application/json"},
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode())
    for _ in range(20):  # the node's per-client rate limit answers 429: back off and retry
        try: d = json.load(urllib.request.urlopen(req, timeout=t)); break
        except urllib.error.HTTPError as e:
            if e.code != 429: raise
            time.sleep(0.5)
    else: raise RuntimeError(f"{method}: rate limited")
    if "error" in d: raise RuntimeError(f"{method}: {d['error']}")
    return d["result"]

def head(n):
    try: return int(rpc(n, "eth_blockNumber"), 16)
    except Exception: return -1

def blk(n, h): return rpc(n, "eth_getBlockByNumber", [hex(h), False])

def guard():
    used = int(subprocess.run(["du", "-sm", W], capture_output=True, text=True).stdout.split()[0])
    if used > CAP_MB: raise SystemExit(f"disk guard: {used} MB > {CAP_MB} MB")

def wait_head(h, n="node1", timeout=None):
    timeout = timeout or (h - max(head(n), 0)) * PERIOD * 3 + 300
    end = time.time() + timeout
    while head(n) < h:
        if time.time() > end: raise TimeoutError(f"{n} head {head(n)} < {h}")
        guard(); time.sleep(5)

def add(case, title, name, status, ev=""):
    c = R.setdefault(case, {"title": title, "checks": []})
    c["checks"].append([name, status, str(ev)[:600]])
    print(f"[{case}] {status:7} {name}: {str(ev)[:200]}", flush=True)

def check(case, title, name, fn):
    try:
        r = fn()
        ok, ev = r if isinstance(r, tuple) else (bool(r), "")
        add(case, title, name, "PASS" if ok else "FAIL", ev)
    except Exception as e:
        add(case, title, name, "FAIL", f"{type(e).__name__}: {e}")

def parity(h, nodes=NODES):
    seen = {}
    for n in nodes:
        b = blk(n, h)
        seen[n] = (b["hash"], b["stateRoot"], b["receiptsRoot"]) if b else None
    ok = len(set(seen.values())) == 1 and None not in seen.values()
    return ok, f"block {h}: " + ("same on " + str(len(nodes)) + " nodes " + str(list(seen.values())[0][0]) if ok else str(seen))

def parity_at(case, title, heights, nodes=NODES):
    for h in heights:
        check(case, title, f"root parity at {h}", lambda h=h: parity(h, nodes))

def cadence(lo, hi, n="node1"):
    prev, bad, hist = None, [], {}
    for h in range(lo, hi + 1):
        ts = int(blk(n, h)["timestamp"], 16)
        if prev is not None:
            hist[ts - prev] = hist.get(ts - prev, 0) + 1
            if ts - prev != PERIOD: bad.append(h)
        prev = ts
    return not bad, f"blocks {lo}..{hi}, gaps {dict(sorted(hist.items()))}, off-cadence {bad[:8]}"

def logs(n, pat, since=0):
    p = f"{W}/{n}.log"
    if not os.path.exists(p): return 0, since
    with open(p, "rb") as f:
        f.seek(since); t = f.read().decode(errors="replace")
        return len(re.findall(pat, t, re.I)), since + len(t.encode())

def sidecar_files(n):
    d = f"{W}/net/{n}/data/xone/pq-sidecars"
    return sum(len(fs) for _, _, fs in os.walk(d)) if os.path.isdir(d) else -1

def sh(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)

def component(case, title, name, crate_test):
    """A deterministic unit/integration test of the crate; recorded as a component check, not a live receipt."""
    if os.environ.get("SKIP_CARGO"): return add(case, title, name + " (component)", "BLOCKED", "SKIP_CARGO set: not run")
    env = dict(os.environ, CARGO_BUILD_JOBS="8")
    r = sh(["nice", "-n", "19", "cargo", "test", "-q", "--features", "pq-devnet"] + crate_test, cwd=REPO, env=env)
    tail = (r.stdout + r.stderr).strip().splitlines()[-3:]
    add(case, title, name + " (component)", "PASS" if r.returncode == 0 else "FAIL", " | ".join(tail))

def finish():
    rows, failed = [], False
    for c, v in sorted(R.items()):
        st = {s for _, s, _ in v["checks"]}
        v["status"] = "FAIL" if "FAIL" in st else "PARTIAL" if "BLOCKED" in st else "PASS"
        failed |= v["status"] == "FAIL"
        rows.append(f"## {c} {v['title']}: {v['status']}\n" + "\n".join(f"- {s}: {n}. {e}" for n, s, e in v["checks"]))
    json.dump(R, open(f"{W}/results.json", "w"), indent=1)
    open(f"{W}/results.md", "w").write("\n\n".join(rows) + "\n")
    print("\n".join(f"{c}: {v['status']}" for c, v in sorted(R.items())))
    return failed

# ---------------------------------------------------------------- run
# The body is split at the "# ---- Tn" markers; ONLY=T3,T4 runs just those cases (the prelude always runs).
_ONLY = [x for x in os.environ.get("ONLY", "").split(",") if x]
_PARTS = open(__file__).read().split("#--- body executed by the stub above\n", 1)[1].split("\n# ---- ")
exec(_PARTS[0])
for _p in _PARTS[1:]:
    if not _ONLY or _p.split()[0] in _ONLY: exec("# ---- " + _p)
sys.exit(1 if finish() else 0)

#--- body executed by the stub above
for _ in range(60):
    if min(head(n) for n in NODES) >= 1: break
    time.sleep(5)
else: raise SystemExit("chain did not start")
check("T0", "Devnet up", "genesis parity", lambda: parity(0))

# T4 prelude: the dev account funds the post-quantum frame account while classical transfers still pass (Stage 3 is 720)
DEV_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEV_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
frame = re.search(r"0x[0-9a-fA-F]{40}", open(f"{W}/acct.addr.json").read()).group(0)
wait_head(300) if not os.environ.get("RESUME") else None
def fund():
    r = sh(["cast", "send", "--private-key", DEV_KEY, "--rpc-url", f"http://127.0.0.1:{B + 100}", "--value", "100ether", "--async", frame])
    return r.returncode == 0, (r.stdout + r.stderr).strip()[:200]
if not os.environ.get("RESUME"):  # RESUME=1: the chain is already past the funding window (a re-run of later cases)
    check("T4", "Measured gas, Bogota, ECDSA freeze", "fund the frame account before the freeze", fund)

# ---- T1 sidecars, Extra v3, parity, cadence, soak
T1 = "WP v0.6 sidecars, epoch proofs, soak"
end = SIDECAR + SOAK * E
wait_head(end + 5)
def extra():
    a, b = blk("node1", SIDECAR - 1)["extraData"], blk("node1", SIDECAR)["extraData"]
    return b.startswith("0x03") and not a.startswith("0x03"), f"extraData[0]: block {SIDECAR - 1} {a[:6]}, block {SIDECAR} {b[:6]}"
check("T1", T1, "Extra v3 (0x03) from the sidecar block", extra)
parity_at("T1", T1, [39, 809, 810, SIDECAR - 1, SIDECAR, SIDECAR + 1, SIDECAR + 10, end])
check("T1", T1, f"cadence {PERIOD}.00 s over {SOAK} epochs after the sidecar block", lambda: cadence(SIDECAR + 1, end))
def pen():
    out = []
    for e in range(SIDECAR // E, end // E + 1):
        m = rpc("node1", "XDPoS_getMasternodesByNumber", [hex(e * E)])
        out.append((e * E, len(m.get("Masternodes", [])), m.get("Penalty")))
    bad = [o for o in out if o[1] != 4 or o[2]]
    return not bad, f"{len(out)} epoch switches, masternodes 4 and no penalty on all" if not bad else f"bad: {bad[:4]}"
check("T1", T1, "4 masternodes, zero penalties over the soak", pen)
def side():
    counts = {n: sidecar_files(n) for n in NODES}
    seen = {n: logs(n, r"sidecar")[0] for n in NODES}
    return all(c > 0 for c in counts.values()), f"files in pq-sidecars {counts}; log lines {seen}"
check("T1", T1, "sidecars stored on every node (Extra v3 sidecar propagation)", side)
proofs = {n: logs(n, r"epoch.?proof")[0] for n in NODES}
add("T1", T1, "epoch proof built, delivered and verified live", "BLOCKED",
    f"epoch proofs built but none reach validators, fix not yet merged; log lines mentioning epoch proof: {proofs}")

# ---- T2 rolling restart
T2 = "Non-archive rolling restart"
before = {n: sidecar_files(n) for n in NODES}
offs = {n: logs(n, "x")[1] for n in NODES}
for n in NODES:
    h0 = head("node1")
    subprocess.run([f"{HERE}/gauntlet.sh", "restart", W, n], check=True, timeout=120)
    def back():
        end_t = time.time() + 240
        while time.time() < end_t:
            if head(n) >= head("node1" if n != "node1" else "node2") - 3 and head(n) > 0:
                return True, f"{n} back at {head(n)}, chain {h0} -> {head('node1' if n != 'node1' else 'node2')}"
            time.sleep(3)
        return False, f"{n} head {head(n)}"
    check("T2", T2, f"restart {n}: rejoins the tip, chain keeps sealing", back)
    time.sleep(10)
after = {n: sidecar_files(n) for n in NODES}
check("T2", T2, "pq-sidecars reload with zero loss", lambda: (all(after[n] >= before[n] > 0 for n in NODES), f"before {before} after {after}"))
check("T2", T2, "zero 'sidecar withheld' stalls", lambda: ((c := sum(logs(n, "withheld", offs[n])[0] for n in NODES)) == 0, f"{c} lines"))
wait_head(head("node1") + 10)
check("T2", T2, "root parity after the rolling restart", lambda: parity(head("rpc") - 3))

# ---- T3 snap sync
T3 = "Hybrid-QC and WP v0.6 snap sync"
# the joiner sees few peers: pin the epoch-switch headers (operator practice, --snap.pins) instead of waiting for two peers
open(f"{W}/pins.txt", "w").write("".join(f"{h} {blk('node1', h)['hash']}\n" for h in range(E, head("node1") + 1, E)))
subprocess.run([f"{HERE}/gauntlet.sh", "joiner", W, "up"], check=True)
def snap():
    t0 = time.time(); tip = head("node1")
    while time.time() - t0 < 900:
        if head("joiner") >= tip: break
        guard(); time.sleep(5)
    else: return False, f"joiner head {head('joiner')} < {tip} after 900 s"
    ok, ev = parity(tip - 2, ["node1", "joiner"])
    return ok, f"synced to {head('joiner')} in {int(time.time() - t0)} s; {ev}"
check("T3", T3, "fresh node --syncmode snap reaches the tip with equal roots", snap)
mode = logs("joiner", r"snap")[0]
add("T3", T3, "joiner took the snap path", "PASS" if mode else "FAIL", f"{mode} log lines mention snap")
# a snap-synced node keeps no block below its pivot (4444 pruned history), so compare blocks it imported
parity_at("T3", T3, [head("joiner") - 5], ["node1", "joiner"])
wait_head(head("node1") + 5)
check("T3", T3, "post-pivot block import parity at the head", lambda: parity(head("joiner") - 2, ["node1", "joiner"]))
subprocess.run([f"{HERE}/gauntlet.sh", "joiner", W, "down"])

# ---- T4 measured gas, Bogota, freeze
T4 = "Measured gas, Bogota, ECDSA freeze"
sched = json.load(open(f"{W}/net/schedule.json"))
for row, k in [("pqMeasuredGasBlock", 990), ("pqExtendedMeasuredGasBlock", 1080), ("pqEcdsaFreezeBlock", FREEZE)]:
    assert sched[row] == k
    parity_at("T4", T4, [k - 1, k, k + 10])
def bogota():
    t = sched["bogotaTime"]; h = 1
    lo, hi = 1, head("node1")
    while lo < hi:
        m = (lo + hi) // 2
        if int(blk("node1", m)["timestamp"], 16) >= t: hi = m
        else: lo = m + 1
    ok, ev = parity(lo, NODES)
    return ok, f"bogotaTime {t} first reached at block {lo}; {ev}"
check("T4", T4, "Bogota time row crossed with equal roots", bogota)
def classical():
    rpcu = f"http://127.0.0.1:{B + 100}"; out = {}
    for name, extra in [("type0", ["--legacy"]), ("type1", ["--access-list", "[]"]), ("type2", [])]:
        r = sh(["cast", "send", "--private-key", DEV_KEY, "--rpc-url", rpcu, "--value", "1", "--async", *extra, "0x00000000000000000000000000000000000000aa"])
        out[name] = "rejected" if r.returncode != 0 else "ACCEPTED"
    return all(v == "rejected" for v in out.values()), str(out)
check("T4", T4, "classical ECDSA transactions rejected after the freeze", classical)
def type6():
    r = sh([X, "pq", "frame-send", "--rpc", f"http://127.0.0.1:{B + 100}", "--key", f"{W}/acct.json", "--password", f"{W}/acct.pw",
            "--to", "0x00000000000000000000000000000000000000aa", "--value", "1", "--json"], timeout=300)
    return r.returncode == 0, (r.stdout + r.stderr).strip()[-300:]
check("T4", T4, "Type 0x06 post-quantum frame transaction succeeds", type6)
component("T4", T4, "ECDSA-only keys cannot authorize Type 0x06 at Stage 3/4", ["-p", "xone-builder", "--test", "pq_frame_ecdsa_freeze"])

# ---- T5 operator safety
T5 = "Operator safety rehearsals"
r = sh([X, "network", "init", "--out", f"{W}/probe", "--masternodes", "4", "--chain-id", "5152", "--upgrades", "private-latest", "--pq", "--pq-v05",
        "--pq-backup", "7200", "--treasury", "0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e"])
subprocess.run(["rm", "-rf", f"{W}/probe"])
if r.returncode == 0:
    add("T5", T5, "Bunker Mode chain generates on the v0.5 registry (backup key in slot 15 of 0x...009b)", "PASS", "network init --pq-v05 --pq-backup 7200 succeeded")
    add("T5", T5, "live Bunker Mode backup-key switch (pqBackupSwitchBlock)", "BLOCKED",
        "generator gap closed; the live switch run itself is not automated here yet, tracked as operator-safety work")
else:
    add("T5", T5, "live Bunker Mode backup-key switch (pqBackupSwitchBlock)", "BLOCKED",
        f"devnet tooling gap, tracked as operator-safety work: the generator refuses a v0.5 registry chain with a backup row ({(r.stderr + r.stdout).strip()[:140]})")
add("T5", T5, "live leanXMSS key-range rotation", "BLOCKED",
    "devnet tooling gap, tracked as operator-safety work: no generator or CLI path rotates a running validator's consensus key range on the v0.5 registry; leaf-export/leaf-import move a leaf log only")
component("T5", T5, "pqV05EquivocationPolicy double-sign evidence", ["-p", "xone-consensus", "--test", "pq_v05_equivocation"])

# ---- T6 verifier and overhead
T6 = "Light-client verifier and hybrid overhead"
def verifier():
    anchor = blk("node1", SIDECAR + 5)["hash"]
    r = sh([X, "verify", "stateless", "--rpc", f"http://127.0.0.1:{B + 100}", "--genesis", f"{W}/net/genesis.json", "--anchor", anchor,
            "--from", str(SIDECAR + 6), "--to", str(SIDECAR + 60), "--workers", "1"], timeout=900)
    open(f"{W}/t6-verify.txt", "w").write(r.stdout + r.stderr)
    return r.returncode == 0, (r.stdout + r.stderr).strip()[-300:]
check("T6", T6, "standalone Extra v3 verifier on live headers (anchor, 55 blocks)", verifier)
def overhead():
    lines = []
    for n in ("node1", "rpc"):
        m = urllib.request.urlopen(f"http://127.0.0.1:{B + 200 + PORT[n]}/metrics", timeout=10).read().decode()
        lines += [f"{n} {l}" for l in m.splitlines() if not l.startswith("#") and re.search(r"pq|p2p_(ingress|egress)|msg.*bytes|verify", l, re.I)]
    open(f"{W}/t6-metrics.txt", "w").write("\n".join(lines) + "\n")
    return len(lines) > 0, f"{len(lines)} pq/p2p/verify metric samples saved to t6-metrics.txt"
check("T6", T6, "hybrid overhead metrics captured (bandwidth, message size, verify CPU)", overhead)

# ---- T7 seal proof and leanSig rows
T7 = "Seal-proof and leanSig rows scheduled early"
for k, name in [(SEAL, "pqV06SealProofBlock"), (LEAN, "pqLeanSigV06Block")]:
    parity_at("T7", T7, [k - 1, k, k + 10])
check("T7", T7, "cadence unbroken across both rows", lambda: cadence(SEAL - 5, LEAN + 20))
component("T7", T7, "0x0101 leanSig 0x0017 gas before and after the row, flipped signature rejected", ["-p", "xone-evm", "--test", "pq_leansig_0017"])

# ---- T8 work still open
T8 = "Checks that wait for open work"
# Optional tracker lookup: the repository and three comma-separated item numbers, in the order below.
tracker_repo = os.environ.get("GAUNTLET_TRACKER_REPO", "")
tracker_items = [x.strip() for x in os.environ.get("GAUNTLET_TRACKER_ITEMS", "").split(",")]
for index, what in enumerate(["leanSig 0x0017 as the consensus signature (ML-DSA-65 to leanSig switch)",
                              "recursive STARK epoch prover and verifier for leanSig",
                              "epoch proofs delivered to validators (fix not yet merged)"]):
    item = tracker_items[index] if index < len(tracker_items) else ""
    s = "unknown"
    if tracker_repo and item.isdigit():
        s = sh(["gh", "issue", "view", item, "-R", tracker_repo, "--json", "state", "-q", ".state"]).stdout.strip() or "unknown"
    add("T8", T8, what, "BLOCKED", f"tracker state: {s}" + ("; closed now, so re-run this check" if s == "CLOSED" else ""))

