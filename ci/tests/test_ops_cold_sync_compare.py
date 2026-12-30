"""ops/bench/cold_sync_compare.py: schedule, verify time, stall abort, secret redaction."""
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "cold_sync_compare", ROOT / "ops/bench/cold_sync_compare.py"
)
cs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cs)

VERIFY_LOG = """
snap: phase accounts (at 1700000000000 ms)
snap: phase storage (at 1700000001000 ms, accounts took 212760 ms)
snap: phase codes (at 1700000002000 ms, storage took 271130 ms)
snap: phase heal (at 1700000003000 ms, codes took 4000 ms)
snap: phase codes after heal (at 1700000004000 ms, heal took 1500 ms)
snap: phase verify (at 1700000005000 ms, codes after heal took 800 ms)
snap: phase idle (at 1700000013021 ms, verify took 8021 ms)
snap: state downloaded in 500 s: 1 accounts, 2 slots, 3 codes; every range proven
snap: installed pivot 100 as an anchored datadir in 510 s total (10 MB over snap/1); executing from 101
snap: served by peer abcd: 9 answers (0 empty), 4 MB
snap: served by peer efgh: 3 answers (0 empty), 1 MB
"""

# A parser that treated the unix `at` stamp as verify time would report 1700000005.000 s.
WRONG_VERIFY_IF_UNIX = 1700000005.000


STUB = textwrap.dedent(
    r"""#!/usr/bin/env python3
    import json, os, sys, time
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from pathlib import Path
    from threading import Thread

    if "check-db" in sys.argv:
        print(json.dumps({"ok": True, "checks": []}))
        sys.exit(0)

    def arg(name, default=None):
        if name in sys.argv:
            i = sys.argv.index(name)
            return sys.argv[i + 1]
        return default

    datadir = Path(arg("--datadir", "."))
    http_port = int(arg("--http.port", "0"))
    metrics_port = int(arg("--metrics.port", "0"))
    stall = os.environ.get("STUB_STALL") == "1"
    secret = os.environ.get("XONE_ETHSTATS", "")
    datadir.mkdir(parents=True, exist_ok=True)
    log_note = datadir / "stub-started"
    log_note.write_text("ok\n")
    # grow once so a non-stall run makes disk progress
    blob = datadir / "blob"
    if not stall:
        blob.write_bytes(b"x" * 4096)

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(n) or b"{}")
            method = req.get("method")
            if method == "eth_syncing":
                result = {"currentBlock": "0x1", "highestBlock": "0x10"} if stall else False
            elif method == "eth_blockNumber":
                result = "0x10"
            elif method == "net_peerCount":
                result = "0x3"
            elif method == "eth_getBlockByNumber":
                result = {"timestamp": hex(int(time.time())), "number": "0x10"}
            else:
                result = None
            body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": result}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            slots = 0 if stall else 12
            phase = 3 if stall else 0
            text = (
                f"xone_snap_phase {phase}\n"
                f"xone_snap_slots_total {slots}\n"
                f"xone_snap_peers 2\n"
                f"xone_snap_pivot_moves_total 0\n"
            )
            body = text.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    rpc = HTTPServer(("127.0.0.1", http_port), H)
    met = HTTPServer(("127.0.0.1", metrics_port), H)
    Thread(target=rpc.serve_forever, daemon=True).start()
    Thread(target=met.serve_forever, daemon=True).start()
    sys.stderr.write("snap: phase accounts (at 1700000000000 ms)\n")
    sys.stderr.write("snap: phase storage (at 1700000000500 ms, accounts took 500 ms)\n")
    sys.stderr.write("snap: phase verify (at 1700000001000 ms, storage took 500 ms)\n")
    sys.stderr.write("snap: phase idle (at 1700000001802 ms, verify took 802 ms)\n")
    sys.stderr.write("snap: installed pivot 16 as an anchored datadir in 2 s total (1 MB over snap/1); executing from 17\n")
    sys.stderr.write("snap: served by peer stubpeer: 1 answers (0 empty), 1 MB\n")
    if secret:
        sys.stderr.write("ethstats connected " + secret + "\n")
    sys.stderr.flush()
    while True:
        time.sleep(0.2)
        if not stall:
            blob.write_bytes(blob.read_bytes() + b"y")
    """
)


def write_stub(path):
    body = "\n".join(line[4:] if line.startswith("    ") else line for line in STUB.splitlines())
    if not body.startswith("#!"):
        body = "#!/usr/bin/env python3\n" + body
    path.write_text(body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


class Logic(unittest.TestCase):
    def test_interleaved_schedule_alternates_baseline_then_candidate(self):
        sched = cs.interleaved_schedule(3)
        self.assertEqual([s["arm"] for s in sched], ["baseline", "candidate"] * 3)
        self.assertEqual([s["pair"] for s in sched], [1, 1, 2, 2, 3, 3])
        with self.assertRaises(ValueError):
            cs.interleaved_schedule(0)

    def test_verify_time_is_the_phase_duration_not_the_unix_stamp(self):
        got = cs.verify_time_s(VERIFY_LOG)
        self.assertEqual(got, 8.021)
        self.assertNotEqual(got, WRONG_VERIFY_IF_UNIX)
        metrics = cs.parse_log_metrics(VERIFY_LOG)
        self.assertEqual(metrics["verify_s"], 8.021)
        self.assertEqual(metrics["accounts_s"], 212.76)
        self.assertEqual(metrics["storage_s"], 271.13)
        self.assertEqual(metrics["snap_peers_served_state"], 2)

    def test_verify_time_from_samples_uses_phase_7(self):
        samples = [
            {"t": 10.0, "phase": 3},
            {"t": 20.0, "phase": 7},
            {"t": 28.5, "phase": 7},
            {"t": 29.0, "phase": 0},
        ]
        self.assertEqual(cs.verify_time_from_samples(samples), 9.0)

    def test_stall_abort_when_disk_and_slots_stay_flat(self):
        flat = [
            {"t": 0, "disk_bytes": 100, "slots": 5},
            {"t": 5, "disk_bytes": 100, "slots": 5},
            {"t": 10, "disk_bytes": 100, "slots": 5},
        ]
        self.assertTrue(cs.stall_abort(flat, 10))
        growing_disk = [
            {"t": 0, "disk_bytes": 100, "slots": 5},
            {"t": 5, "disk_bytes": 150, "slots": 5},
            {"t": 10, "disk_bytes": 150, "slots": 5},
        ]
        self.assertFalse(cs.stall_abort(growing_disk, 10))
        growing_slots = [
            {"t": 0, "disk_bytes": 100, "slots": 5},
            {"t": 5, "disk_bytes": 100, "slots": 9},
            {"t": 10, "disk_bytes": 100, "slots": 9},
        ]
        self.assertFalse(cs.stall_abort(growing_slots, 10))

    def test_redact_hides_ethstats_secret_and_known_secret_strings(self):
        secret = "s3cr3tVALUE"
        text = (
            f"start --ethstats node:{secret}@stats.example:443 "
            f"ETHSTATS_SECRET={secret} XONE_ETHSTATS=node:{secret}@stats.example:443 "
            f"plain {secret}"
        )
        out = cs.redact(text, (secret,))
        self.assertNotIn(secret, out)
        self.assertIn("<redacted>", out)

    def test_median_range_and_gain_claim_need_three_pairs(self):
        stats = cs.median_range([10, 12, 11])
        self.assertEqual(stats["median"], 11)
        self.assertEqual(stats["range"], 2)
        claim = cs.gain_claim([100, 101, 102], [70, 71, 72])
        self.assertTrue(claim["accepted"])
        overlap = cs.gain_claim([100, 140, 180], [90, 130, 170])
        self.assertFalse(overlap["accepted"])
        one = cs.gain_claim([100], [70])
        self.assertFalse(one["accepted"])

    def test_load_peers_skips_comments_and_requires_enode(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "peers.txt"
            p.write_text("# snap servers\nenode://abc@127.0.0.1:30303\n\n")
            self.assertEqual(cs.load_peers(p), ["enode://abc@127.0.0.1:30303"])
            p.write_text("not-an-enode\n")
            with self.assertRaises(ValueError):
                cs.load_peers(p)


class Live(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        self.stub = self.t / "xone-stub"
        write_stub(self.stub)
        self.peers = self.t / "peers.txt"
        self.peers.write_text("enode://abc@127.0.0.1:30303\n")
        self.pins = self.t / "pins.txt"
        self.pins.write_text("1 0x" + "11" * 32 + "\n")

    def tearDown(self):
        self.tmp.cleanup()

    def run_harness(self, extra, env=None):
        out = self.t / "out"
        cmd = [
            sys.executable,
            "-I",
            str(ROOT / "ops/bench/cold_sync_compare.py"),
            "--baseline",
            str(self.stub),
            "--candidate",
            str(self.stub),
            "--peers",
            str(self.peers),
            "--pins",
            str(self.pins),
            "--out",
            str(out),
            "--pairs",
            "1",
            "--sample-s",
            "0.2",
            "--timeout-s",
            "8",
            "--stop-wait-s",
            "2",
            "--tip-max-age",
            "120",
            *extra,
        ]
        e = os.environ.copy()
        if env:
            e.update(env)
        r = subprocess.run(cmd, capture_output=True, text=True, env=e, timeout=30)
        return r, out

    def test_one_pair_samples_both_arms_records_verify_and_runs_check_db(self):
        r, out = self.run_harness(["--stall-s", "30"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        base = json.loads((out / "01-baseline" / "result.json").read_text())
        cand = json.loads((out / "02-candidate" / "result.json").read_text())
        self.assertEqual(base["arm"], "baseline")
        self.assertEqual(cand["arm"], "candidate")
        self.assertEqual(base["status"], "tip")
        self.assertEqual(cand["status"], "tip")
        self.assertTrue(base["check_db_ok"])
        self.assertTrue(cand["check_db_ok"])
        self.assertEqual(base["verify_s"], 0.802)
        self.assertEqual(cand["verify_s"], 0.802)
        self.assertIsNotNone(base["load_median"])
        self.assertIsNotNone(cand["load_median"])
        self.assertIsNotNone(base["cpu_s"])
        self.assertIsNotNone(cand["cpu_s"])
        self.assertTrue((out / "01-baseline" / "check-db.json").exists())
        self.assertTrue((out / "02-candidate" / "samples.csv").exists())
        summary = (out / "summary.md").read_text()
        self.assertIn("baseline", summary)
        self.assertIn("candidate", summary)

    def test_stalled_run_aborts_when_disk_and_storage_stay_flat(self):
        r, out = self.run_harness(["--stall-s", "1"], env={"STUB_STALL": "1"})
        self.assertNotEqual(r.returncode, 0)
        result = json.loads((out / "01-baseline" / "result.json").read_text())
        self.assertEqual(result["status"], "stalled")
        self.assertIn("stalled", r.stderr + r.stdout)

    def test_dry_run_and_live_output_never_print_the_ethstats_secret(self):
        secret = "never-print-this-secret"
        r, out = self.run_harness(
            ["--dry-run", "--ethstats-name", "bench-node"],
            env={"ETHSTATS_SECRET": secret},
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        blob = r.stdout + r.stderr + (out / "procedure.json").read_text()
        self.assertNotIn(secret, blob)
        r, out = self.run_harness(
            ["--stall-s", "30", "--ethstats-name", "bench-node"],
            env={"ETHSTATS_SECRET": secret},
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        printed = r.stdout + r.stderr
        self.assertNotIn(secret, printed)
        for path in out.rglob("*"):
            if path.is_file() and path.suffix in {".json", ".md", ".txt", ".log", ".csv"}:
                self.assertNotIn(secret, path.read_text(errors="replace"), path)


if __name__ == "__main__":
    unittest.main()
