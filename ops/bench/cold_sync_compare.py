#!/usr/bin/env python3
"""Repeatable XDC Mainnet cold-sync comparison: fixed snap peers, interleaved pairs.

  ops/bench/cold-sync-compare.sh --baseline BIN --candidate BIN --peers FILE --pins FILE --out DIR

Each run starts from an empty datadir, with the same flags and the same snap-serving peer set.
Baseline and candidate alternate. Host load and process CPU are sampled on both arms. Verify
time is the duration of the snap verify phase, not the unix timestamp on the phase line.
`xone check-db --json` runs after every finished run. A run whose datadir bytes and stored
slots stay unchanged for --stall-s seconds is aborted. Ethstats secrets never appear in
printed text, saved commands or summaries.

This tool records measurements. It does not claim a gain from one unpaired run.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

PHASE_LINE = re.compile(
    r"snap: phase (?P<name>.+?) \(at (?P<at>\d+) ms(?:, (?P<prev>.+?) (?P<kind>took|for) (?P<ms>\d+) ms)?\)"
)
STATE_DOWNLOADED = re.compile(r"snap: state downloaded in (?P<s>\d+) s")
INSTALLED = re.compile(r"snap: installed pivot (?P<pivot>\d+) as an anchored datadir in (?P<s>\d+) s")
PIVOT_MOVE = re.compile(r"snap: pivot move reason:|moving pivot")
SERVED = re.compile(r"snap: served by peer (?P<peer>\S+): (?P<n>\d+) answers")
ETHSTATS_FLAG = re.compile(r"(--ethstats[= ]+)([^:\s]+):([^@\s]+)@")
ETHSTATS_ENV = re.compile(r"\b((?:XONE_|GETH_|XDC_)?ETHSTATS(?:_SECRET)?=)(\S+)")
XONE_ETHSTATS = re.compile(r"\b(XONE_ETHSTATS=)(\S+)")
URL_USERINFO = re.compile(r"(://[^:/@\s]+:)([^@/\s]+)@")

DEFAULT_FLAGS = [
    "--network",
    "mainnet",
    "--syncmode",
    "snap",
    "--state.disk",
    "--gcmode",
    "full",
    "--history.transactions",
    "4096",
    "--nodiscover",
    "--http",
    "--http.addr",
    "127.0.0.1",
    "--http.api",
    "eth,net,web3",
    "--metrics",
    "--metrics.addr",
    "127.0.0.1",
]


def redact(text, secrets=()):
    """Hide ethstats secrets, env secrets and URL userinfo. Known secret strings are wiped too."""
    if text is None:
        return ""
    out = str(text)
    out = ETHSTATS_FLAG.sub(r"\1\2:<redacted>@", out)
    out = ETHSTATS_ENV.sub(r"\1<redacted>", out)
    out = XONE_ETHSTATS.sub(r"\1<redacted>", out)
    out = URL_USERINFO.sub(r"\1<redacted>@", out)
    for secret in secrets:
        if secret:
            out = out.replace(secret, "<redacted>")
    return out


def emit(text, secrets=(), file=None):
    print(redact(text, secrets), file=file or sys.stdout, flush=True)


def interleaved_schedule(pairs):
    """Baseline, candidate, repeated `pairs` times. pairs must be at least 1."""
    if pairs < 1:
        raise ValueError("pairs must be at least 1")
    out = []
    for i in range(pairs):
        out.append({"index": 2 * i + 1, "pair": i + 1, "arm": "baseline"})
        out.append({"index": 2 * i + 2, "pair": i + 1, "arm": "candidate"})
    return out


def parse_phase_times(log_text):
    """Phase durations in seconds from snap phase lines.

    A line `snap: phase NAME (at UNIX ms, PREV took N ms)` records how long PREV took.
    Progress lines use `for` and do not close the phase. The unix `at` value is a wall
    clock, never a duration.
    """
    times = {}
    starts = {}
    last_at = {}
    for raw in log_text.splitlines():
        m = PHASE_LINE.search(raw)
        if not m:
            continue
        name = m.group("name")
        at_ms = int(m.group("at"))
        starts.setdefault(name, at_ms)
        last_at[name] = at_ms
        prev = m.group("prev")
        kind = m.group("kind")
        ms = m.group("ms")
        if prev and kind == "took" and ms is not None:
            times[prev] = int(ms) / 1000.0
    return {"took_s": times, "start_ms": starts, "last_ms": last_at}


def verify_time_s(log_text):
    """Seconds spent in the snap verify phase.

    Prefer `verify took N ms` on the following phase line. If verify is last, take the
    wall time from the verify start stamp to the download-done or install line. Never
    report the `at <unix> ms` field as the verify duration.
    """
    parsed = parse_phase_times(log_text)
    took = parsed["took_s"].get("verify")
    if took is not None:
        return took
    start = parsed["start_ms"].get("verify")
    if start is None:
        return None
    end = None
    seen_verify = False
    for raw in log_text.splitlines():
        m = PHASE_LINE.search(raw)
        if m and m.group("name") == "verify":
            seen_verify = True
            continue
        if not seen_verify:
            continue
        if STATE_DOWNLOADED.search(raw) or INSTALLED.search(raw):
            # no later phase line: duration is unknown from a unix stamp on those lines
            break
        if m and m.group("kind") == "took" and m.group("prev") == "verify":
            return int(m.group("ms")) / 1000.0
    # Fall back to the last verify-phase timestamp minus the start, still not the unix value.
    last = parsed["last_ms"].get("verify")
    if last is not None and last >= start:
        # last==start means we only saw the opening line; look at following log timestamps if any
        if last > start:
            return (last - start) / 1000.0
    # Search for a later phase or a download-done line and use its `at` only as an end stamp
    # together with the verify start stamp.
    after = False
    end_ms = None
    for raw in log_text.splitlines():
        m = PHASE_LINE.search(raw)
        if m and m.group("name") == "verify":
            after = True
            continue
        if not after:
            continue
        if m:
            end_ms = int(m.group("at"))
            break
    if end_ms is not None and end_ms >= start:
        return (end_ms - start) / 1000.0
    return None


def verify_time_from_samples(samples):
    """Wall seconds of snap phase 7 (verify) from sampler rows. Used when the log has no
    following phase line that would print `verify took N ms`."""
    start = None
    end = None
    for s in samples:
        phase = s.get("phase")
        if phase is None:
            continue
        if int(phase) == 7 and start is None:
            start = s["t"]
        if start is not None and int(phase) != 7 and end is None:
            end = s["t"]
            break
    if start is None:
        return None
    if end is None:
        end = samples[-1]["t"] if samples else start
    return max(0.0, end - start)


def parse_log_metrics(log_text):
    phases = parse_phase_times(log_text)["took_s"]
    downloaded = None
    installed = None
    pivot = None
    served = []
    moves = 0
    for raw in log_text.splitlines():
        m = STATE_DOWNLOADED.search(raw)
        if m:
            downloaded = int(m.group("s"))
        m = INSTALLED.search(raw)
        if m:
            installed = int(m.group("s"))
            pivot = int(m.group("pivot"))
        if PIVOT_MOVE.search(raw):
            moves += 1
        m = SERVED.search(raw)
        if m:
            served.append({"peer": m.group("peer"), "answers": int(m.group("n"))})
    return {
        "accounts_s": phases.get("accounts"),
        "storage_s": phases.get("storage"),
        "codes_s": phases.get("codes"),
        "heal_s": phases.get("heal"),
        "verify_s": verify_time_s(log_text),
        "download_s": downloaded,
        "install_s": installed,
        "pivot": pivot,
        "pivot_moves": moves,
        "served_peers": served,
        "snap_peers_served_state": len(served),
    }


def median_range(values):
    nums = [v for v in values if v is not None]
    if not nums:
        return {"n": 0, "median": None, "min": None, "max": None, "range": None}
    return {
        "n": len(nums),
        "median": statistics.median(nums),
        "min": min(nums),
        "max": max(nums),
        "range": max(nums) - min(nums),
    }


def ranges_overlap(a, b):
    if not a or not b:
        return True
    return not (max(a) < min(b) or max(b) < min(a))


def gain_claim(baseline_times, candidate_times, pair_phase=None, min_gain_s=20.0):
    """A wall-time claim is accepted only when the ranges do not overlap, or when a
    phase counter moves in the same direction in every pair. One unpaired run is never a gain.
    """
    b = [v for v in baseline_times if v is not None]
    c = [v for v in candidate_times if v is not None]
    if len(b) < 3 or len(c) < 3 or len(b) != len(c):
        return {
            "accepted": False,
            "reason": "need at least three paired runs of each build",
        }
    b_med = statistics.median(b)
    c_med = statistics.median(c)
    gain = b_med - c_med
    overlap = ranges_overlap(b, c)
    phase_ok = False
    if pair_phase:
        deltas = []
        for left, right in pair_phase:
            if left is None or right is None:
                deltas.append(None)
            else:
                deltas.append(right - left)
        if deltas and all(d is not None and d < 0 for d in deltas):
            phase_ok = True
        if deltas and all(d is not None and d > 0 for d in deltas):
            phase_ok = True
    if gain < min_gain_s:
        return {
            "accepted": False,
            "reason": "median gain is below the claim threshold",
            "median_gain_s": gain,
            "ranges_overlap": overlap,
        }
    if not overlap or phase_ok:
        return {
            "accepted": True,
            "reason": "ranges do not overlap" if not overlap else "phase counter moved in every pair",
            "median_gain_s": gain,
            "ranges_overlap": overlap,
        }
    return {
        "accepted": False,
        "reason": "time ranges overlap and no phase counter moved in every pair",
        "median_gain_s": gain,
        "ranges_overlap": True,
    }


def stall_abort(samples, stall_s):
    """True when disk bytes and stored slots both stay unchanged for stall_s.

    samples: iterable of dicts with t, disk_bytes, slots (slots may be None).
    Progress is a rise in disk bytes or in slots. A missing slots reading counts as
    unchanged slots, so disk growth still counts as progress.
    """
    if stall_s <= 0:
        raise ValueError("stall_s must be positive")
    last_disk = None
    last_slots = None
    last_progress_t = None
    for s in samples:
        t = s["t"]
        disk = s.get("disk_bytes") or 0
        slots = s.get("slots")
        progressed = False
        if last_disk is None:
            progressed = True
        else:
            if disk > last_disk:
                progressed = True
            if slots is not None and (last_slots is None or slots > last_slots):
                progressed = True
        if progressed:
            last_progress_t = t
            last_disk = max(disk, last_disk or 0)
            if slots is not None:
                last_slots = slots if last_slots is None else max(slots, last_slots)
        elif last_progress_t is not None and (t - last_progress_t) >= stall_s:
            return True
    return False


def load_peers(path):
    peers = []
    for raw in Path(path).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("enode://"):
            raise ValueError(f"peer line is not an enode URL: {line}")
        peers.append(line)
    if not peers:
        raise ValueError("peer set is empty")
    return peers


def write_peer_files(datadir, peers):
    datadir = Path(datadir)
    datadir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(peers, indent=2) + "\n"
    (datadir / "static-nodes.json").write_text(payload)
    (datadir / "trusted-nodes.json").write_text(payload)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def host_snapshot():
    model = ""
    cores = os.cpu_count() or 0
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                model = line.split(":", 1)[1].strip()
                break
    except OSError:
        model = ""
    load1 = load5 = load15 = None
    try:
        parts = Path("/proc/loadavg").read_text().split()
        load1, load5, load15 = (float(parts[0]), float(parts[1]), float(parts[2]))
    except (OSError, IndexError, ValueError):
        pass
    return {
        "cpu_model": model,
        "logical_cpus": cores,
        "load1": load1,
        "load5": load5,
        "load15": load15,
    }


def dir_bytes(path):
    total = 0
    root = Path(path)
    if not root.exists():
        return 0
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            fp = Path(dirpath) / name
            try:
                total += fp.stat().st_size
            except OSError:
                pass
    return total


def proc_cpu_s(pid, clk=None):
    if clk is None:
        clk = os.sysconf("SC_CLK_TCK")
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    rparen = stat.rfind(")")
    fields = stat[rparen + 2 :].split()
    # after comm: field 14 utime, 15 stime (1-based of the whole stat; 12 and 13 of this split)
    try:
        ticks = int(fields[11]) + int(fields[12])
    except (IndexError, ValueError):
        return None
    return ticks / float(clk)


def proc_hwm_kib(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except (OSError, IndexError, ValueError):
        return None
    return None


def scrape_metrics(url, timeout=2.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        return {}
    out = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0].split("{", 1)[0]
        try:
            out[name] = float(parts[-1])
        except ValueError:
            continue
    return out


def rpc(url, method, params, timeout=5.0):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read())
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or "result" not in data:
        return None
    return data["result"]


def hex_int(v):
    if v is None:
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.startswith("0x"):
        return int(v, 16)
    return None


def tip_reached(rpc_url, max_age_s=60):
    syncing = rpc(rpc_url, "eth_syncing", [])
    if syncing is None:
        return False, None, None
    head = hex_int(rpc(rpc_url, "eth_blockNumber", []))
    peers = hex_int(rpc(rpc_url, "net_peerCount", []))
    if syncing is not False:
        return False, head, peers
    if not head:
        return False, head, peers
    block = rpc(rpc_url, "eth_getBlockByNumber", ["latest", False])
    if not isinstance(block, dict):
        return False, head, peers
    ts = hex_int(block.get("timestamp"))
    if ts is None:
        return False, head, peers
    age = time.time() - ts
    return age <= max_age_s, head, peers


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def build_node_argv(binary, datadir, pins, http_port, p2p_port, metrics_port, gap_rpc=None, extra=()):
    argv = [
        str(binary),
        *DEFAULT_FLAGS,
        "--datadir",
        str(datadir),
        "--snap.pins",
        str(pins),
        "--http.port",
        str(http_port),
        "--port",
        str(p2p_port),
        "--metrics.port",
        str(metrics_port),
    ]
    if gap_rpc:
        argv.extend(["--snap.gap-rpc", gap_rpc])
    argv.extend(extra)
    return argv


def ethstats_env(name, secret, host):
    if not secret:
        return {}
    if not name:
        raise ValueError("ethstats name is required when ETHSTATS_SECRET is set")
    return {"XONE_ETHSTATS": f"{name}:{secret}@{host}"}


def check_db(binary, datadir, network="mainnet"):
    r = subprocess.run(
        [str(binary), "check-db", "--datadir", str(datadir), "--network", network, "--json"],
        capture_output=True,
        text=True,
    )
    report = None
    try:
        report = json.loads(r.stdout.strip() or "null")
    except json.JSONDecodeError:
        report = {"ok": False, "error": "check-db did not print JSON", "stdout": r.stdout, "stderr": r.stderr}
    ok = r.returncode == 0 and isinstance(report, dict) and report.get("ok") is True
    return ok, report, r.returncode


def stop_proc(proc, wait_s=60):
    if proc.poll() is not None:
        return proc.returncode
    proc.send_signal(signal.SIGTERM)
    try:
        return proc.wait(timeout=wait_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait(timeout=10)


def refresh_pins(pins_path, rpc_urls, begin, end):
    helper = Path(__file__).resolve().parents[1] / "tools" / "xone-snap-pins.py"
    cmd = [sys.executable, "-I", str(helper)]
    for url in rpc_urls:
        cmd.extend(["--rpc", url])
    cmd.extend([str(begin), str(end)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(redact(r.stderr or r.stdout or "pins refresh failed"))
    Path(pins_path).write_text(r.stdout)
    return pins_path


def sample_row(t0, pid, datadir, metrics_url):
    metrics = scrape_metrics(metrics_url) if metrics_url else {}
    slots = metrics.get("xone_snap_slots_total")
    return {
        "t": time.time() - t0,
        "unix": time.time(),
        "load1": host_snapshot()["load1"],
        "cpu_s": proc_cpu_s(pid) if pid else None,
        "hwm_kib": proc_hwm_kib(pid) if pid else None,
        "disk_bytes": dir_bytes(datadir),
        "slots": None if slots is None else int(slots),
        "phase": metrics.get("xone_snap_phase"),
        "snap_peers": metrics.get("xone_snap_peers"),
        "pivot_moves": metrics.get("xone_snap_pivot_moves_total"),
    }


def write_samples(path, rows):
    fields = [
        "t",
        "unix",
        "load1",
        "cpu_s",
        "hwm_kib",
        "disk_bytes",
        "slots",
        "phase",
        "snap_peers",
        "pivot_moves",
    ]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for row in rows:
            w.writerow({k: row.get(k) for k in fields})


def run_one(args, spec, peers, secrets):
    arm = spec["arm"]
    binary = Path(args.baseline if arm == "baseline" else args.candidate)
    run_dir = Path(args.out) / f"{spec['index']:02d}-{arm}"
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True)
    datadir = run_dir / "datadir"
    datadir.mkdir()
    write_peer_files(datadir, peers)
    pins_src = Path(args.pins)
    pins = run_dir / "pins.txt"
    if args.pins_rpc:
        if args.pins_begin is None or args.pins_end is None:
            raise SystemExit("pins refresh needs --pins-begin and --pins-end")
        refresh_pins(pins, args.pins_rpc, args.pins_begin, args.pins_end)
    else:
        shutil.copy(pins_src, pins)

    http_port = args.http_port or free_port()
    p2p_port = args.p2p_port or free_port()
    metrics_port = args.metrics_port or free_port()
    argv = build_node_argv(
        binary, datadir, pins, http_port, p2p_port, metrics_port, gap_rpc=args.gap_rpc
    )
    env = os.environ.copy()
    env.update(ethstats_env(args.ethstats_name, os.environ.get("ETHSTATS_SECRET", ""), args.ethstats_host))
    host_before = host_snapshot()
    emit(
        f"run {spec['index']} {arm}: load {host_before['load1']} cpu {host_before['cpu_model']} "
        f"cpus {host_before['logical_cpus']}",
        secrets,
    )
    log_path = run_dir / "node.log"
    logf = open(log_path, "w")
    t0 = time.time()
    try:
        proc = subprocess.Popen(argv, stdout=logf, stderr=subprocess.STDOUT, env=env)
    except OSError as e:
        logf.close()
        emit(f"run {spec['index']} {arm}: cannot start binary: {e}", secrets, file=sys.stderr)
        result = {
            "index": spec["index"],
            "pair": spec["pair"],
            "arm": arm,
            "status": "exited",
            "binary": str(binary),
            "error": str(e),
            "check_db_ok": False,
        }
        (run_dir / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        return result
    rpc_url = f"http://127.0.0.1:{http_port}"
    metrics_url = f"http://127.0.0.1:{metrics_port}/metrics"
    samples = []
    status = "running"
    tip_s = None
    head = None
    peers_at_tip = None
    peak_hwm = 0
    peak_disk = 0
    try:
        while True:
            time.sleep(args.sample_s)
            row = sample_row(t0, proc.pid, datadir, metrics_url)
            samples.append(row)
            if row["hwm_kib"]:
                peak_hwm = max(peak_hwm, row["hwm_kib"])
            peak_disk = max(peak_disk, row["disk_bytes"])
            if proc.poll() is not None:
                status = "exited"
                break
            reached, head, peers_at_tip = tip_reached(rpc_url, args.tip_max_age)
            if reached:
                tip_s = time.time() - t0
                status = "tip"
                break
            if stall_abort(samples, args.stall_s):
                status = "stalled"
                emit(f"run {spec['index']} {arm}: abort, no disk or storage progress for {args.stall_s} s", secrets)
                break
            if (time.time() - t0) >= args.timeout_s:
                status = "timeout"
                break
    finally:
        cpu_s = proc_cpu_s(proc.pid)
        stop_proc(proc, wait_s=args.stop_wait_s)
        logf.close()
        # redact the saved log so a later cat of the run dir cannot print a secret
        log_text = redact(log_path.read_text(errors="replace"), secrets)
        log_path.write_text(log_text)

    # disk after stop, including shutdown compaction
    final_disk = dir_bytes(datadir)
    peak_disk = max(peak_disk, final_disk)
    write_samples(run_dir / "samples.csv", samples)
    loads = [s["load1"] for s in samples if s.get("load1") is not None]
    log_metrics = parse_log_metrics(log_text)
    if log_metrics.get("verify_s") is None:
        log_metrics["verify_s"] = verify_time_from_samples(samples)
    check_ok, check_report, check_code = (False, None, None)
    if status == "tip":
        check_ok, check_report, check_code = check_db(binary, datadir)
        (run_dir / "check-db.json").write_text(json.dumps(check_report, indent=2) + "\n")
        if not check_ok:
            status = "check-db-failed"
    result = {
        "index": spec["index"],
        "pair": spec["pair"],
        "arm": arm,
        "status": status,
        "binary": str(binary),
        "binary_sha256": sha256_file(binary),
        "host_before": host_before,
        "load_median": statistics.median(loads) if loads else None,
        "load_max": max(loads) if loads else None,
        "time_to_tip_s": tip_s,
        "cpu_s": cpu_s,
        "peak_hwm_kib": peak_hwm or None,
        "peak_disk_bytes": peak_disk,
        "final_disk_bytes": final_disk,
        "head": head,
        "peers_at_tip": peers_at_tip,
        "check_db_ok": check_ok if status != "tip" else check_ok,
        "check_db_exit": check_code,
        "gap_rpc": bool(args.gap_rpc),
        "tunnel": bool(args.tunnel),
        "peer_count": len(peers),
        **log_metrics,
    }
    # command is stored redacted; ethstats secret is only in the child environment
    result["argv"] = [redact(a, secrets) for a in argv]
    (run_dir / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    line = (
        f"{spec['index']:02d} {arm} status={status} tip_s={tip_s} verify_s={result['verify_s']} "
        f"cpu_s={cpu_s} load_median={result['load_median']} check_db={check_ok}"
    )
    (run_dir / "result.txt").write_text(redact(line, secrets) + "\n")
    emit(line, secrets)
    return result


def summarize(results):
    by_arm = {"baseline": [], "candidate": []}
    for r in results:
        by_arm[r["arm"]].append(r)
    metrics = [
        "time_to_tip_s",
        "accounts_s",
        "storage_s",
        "verify_s",
        "cpu_s",
        "peak_hwm_kib",
        "peak_disk_bytes",
        "final_disk_bytes",
        "pivot_moves",
        "snap_peers_served_state",
        "peers_at_tip",
        "load_median",
    ]
    summary = {"runs": results, "arms": {}}
    for arm, rows in by_arm.items():
        finished = [r for r in rows if r["status"] == "tip" and r.get("check_db_ok")]
        arm_sum = {"finished": len(finished), "metrics": {}}
        for m in metrics:
            arm_sum["metrics"][m] = median_range([r.get(m) for r in finished])
        summary["arms"][arm] = arm_sum
    pairs = []
    base = [r for r in results if r["arm"] == "baseline"]
    cand = [r for r in results if r["arm"] == "candidate"]
    for b, c in zip(base, cand):
        pairs.append((b.get("accounts_s"), c.get("accounts_s")))
    claim = gain_claim(
        [r.get("time_to_tip_s") for r in base if r["status"] == "tip" and r.get("check_db_ok")],
        [r.get("time_to_tip_s") for r in cand if r["status"] == "tip" and r.get("check_db_ok")],
        pair_phase=pairs,
    )
    summary["gain_claim"] = claim
    return summary


def write_summary(out, summary, secrets):
    Path(out, "summary.json").write_text(redact(json.dumps(summary, indent=2), secrets) + "\n")
    lines = ["# Mainnet cold-sync comparison", "", "Runs in launch order:", ""]
    for r in summary["runs"]:
        lines.append(
            f"- {r['index']:02d} {r['arm']}: status={r['status']} tip_s={r.get('time_to_tip_s')} "
            f"verify_s={r.get('verify_s')} cpu_s={r.get('cpu_s')} load_median={r.get('load_median')} "
            f"check_db={r.get('check_db_ok')}"
        )
    lines += ["", "Median and range of finished checked runs:", ""]
    for arm, data in summary["arms"].items():
        lines.append(f"## {arm} ({data['finished']} finished)")
        for name, stats in data["metrics"].items():
            lines.append(
                f"- {name}: median={stats['median']} min={stats['min']} max={stats['max']} range={stats['range']}"
            )
        lines.append("")
    claim = summary["gain_claim"]
    lines.append(f"Gain claim accepted: {claim['accepted']} ({claim['reason']})")
    Path(out, "summary.md").write_text(redact("\n".join(lines) + "\n", secrets))


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", help="baseline xone binary")
    p.add_argument("--candidate", help="candidate xone binary")
    p.add_argument("--peers", help="file of snap-serving enode URLs, one per line")
    p.add_argument("--pins", help="snap pins file")
    p.add_argument("--out", help="series output directory")
    p.add_argument("--pairs", type=int, default=3)
    p.add_argument("--stall-s", type=float, default=900)
    p.add_argument("--sample-s", type=float, default=1)
    p.add_argument("--timeout-s", type=float, default=7200)
    p.add_argument("--stop-wait-s", type=float, default=120)
    p.add_argument("--tip-max-age", type=float, default=60)
    p.add_argument("--host", default="", help="host label recorded in the series metadata")
    p.add_argument("--gap-rpc", default="")
    p.add_argument("--tunnel", action="store_true", help="record that a tunnel is in use")
    p.add_argument("--http-port", type=int, default=0)
    p.add_argument("--p2p-port", type=int, default=0)
    p.add_argument("--metrics-port", type=int, default=0)
    p.add_argument("--ethstats-name", default="")
    p.add_argument("--ethstats-host", default="stats.xdcindia.com:443")
    p.add_argument("--pins-rpc", action="append", default=[])
    p.add_argument("--pins-begin", type=int)
    p.add_argument("--pins-end", type=int)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--summarize", help="recompute summary from an existing series directory")
    p.add_argument("--parse-log", help="print metrics parsed from one node log")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    secrets = tuple(s for s in [os.environ.get("ETHSTATS_SECRET", "")] if s)
    if args.parse_log:
        text = Path(args.parse_log).read_text(errors="replace")
        emit(json.dumps(parse_log_metrics(text), indent=2), secrets)
        return 0
    if args.summarize:
        out = Path(args.summarize)
        results = []
        for path in sorted(out.glob("*/result.json")):
            results.append(json.loads(path.read_text()))
        summary = summarize(results)
        write_summary(out, summary, secrets)
        emit((out / "summary.md").read_text(), secrets)
        return 0
    missing = [n for n in ("baseline", "candidate", "peers", "pins", "out") if not getattr(args, n)]
    if missing:
        emit("missing " + ", ".join("--" + m for m in missing), secrets, file=sys.stderr)
        return 2
    peers = load_peers(args.peers)
    schedule = interleaved_schedule(args.pairs)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    meta = {
        "host": args.host,
        "host_snapshot": host_snapshot(),
        "pairs": args.pairs,
        "peer_count": len(peers),
        "gap_rpc": bool(args.gap_rpc),
        "tunnel": bool(args.tunnel),
        "stall_s": args.stall_s,
        "baseline_sha256": sha256_file(args.baseline),
        "candidate_sha256": sha256_file(args.candidate),
        "schedule": schedule,
    }
    (out / "procedure.json").write_text(redact(json.dumps(meta, indent=2), secrets) + "\n")
    if args.dry_run:
        emit(json.dumps({"schedule": schedule, "peer_count": len(peers), "flags": DEFAULT_FLAGS}, indent=2), secrets)
        return 0
    results = []
    for spec in schedule:
        result = run_one(args, spec, peers, secrets)
        results.append(result)
        if result["status"] == "check-db-failed":
            emit("series stopped: check-db failed", secrets, file=sys.stderr)
            break
        if result["status"] in ("stalled", "timeout", "exited"):
            emit(f"series stopped: run {result['index']} {result['status']}", secrets, file=sys.stderr)
            break
    summary = summarize(results)
    write_summary(out, summary, secrets)
    emit((out / "summary.md").read_text(), secrets)
    failed = [r for r in results if r["status"] != "tip" or not r.get("check_db_ok")]
    return 1 if failed or len(results) < args.pairs * 2 else 0


if __name__ == "__main__":
    sys.exit(main())
