"""ci/build-pgo.sh and ci/pgo-train.sh: pins, default features, separate instrumented output."""
from pathlib import Path
import hashlib
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PgoPipeline(unittest.TestCase):
    def test_training_inputs_match_their_pins(self):
        pins = (ROOT / "ci" / "pgo" / "training-inputs.sha256").read_text().splitlines()
        rows = [l.split() for l in pins if l.strip() and not l.startswith("#")]
        kinds = {r[0] for r in rows}
        self.assertEqual(kinds, {"blocks", "rpc"})
        for row in rows:
            want = row[-1]
            got = hashlib.sha256((ROOT / row[1]).read_bytes()).hexdigest()
            self.assertEqual(got, want, row[1])

    def test_changed_training_input_is_refused(self):
        corpus = ROOT / "ci" / "pgo" / "rpc-corpus.jsonl"
        original = corpus.read_bytes()
        try:
            corpus.write_bytes(original + b"\n")
            r = subprocess.run(
                ["bash", "ci/pgo-train.sh", "/bin/false", "target/pgo-test-prof"],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("pinned training input", r.stderr)
        finally:
            corpus.write_bytes(original)

    def test_builds_keep_default_features(self):
        text = (ROOT / "ci" / "build-pgo.sh").read_text()
        builds = [l for l in text.splitlines() if re.search(r"cargo build", l)]
        self.assertTrue(builds)
        for line in builds:
            self.assertNotIn("--no-default-features", line, line)
            self.assertIn("--locked", line, line)

    def test_instrumented_binary_is_not_written_to_target_release(self):
        text = (ROOT / "ci" / "build-pgo.sh").read_text()
        self.assertIn("--target-dir \"$target/pgo-instrumented\"", text)
        self.assertIn("-Cprofile-generate=", text)
        self.assertIn("-Cprofile-use=", text)
        self.assertIn("-pgo-warn-missing-function", text)

    def test_corpus_covers_the_rpc_hot_paths(self):
        text = (ROOT / "ci" / "pgo" / "rpc-corpus.jsonl").read_text()
        for method in ("eth_call", "eth_getBalance", "eth_getStorageAt", "eth_getLogs"):
            self.assertIn('"' + method + '"', text)



class CorpusReplay(unittest.TestCase):
    """Send ci/pgo/rpc-corpus.jsonl through the replay code embedded in ci/pgo-train.sh.

    The stub node answers like xone on the imported Apothem range: an eth_call to the
    contract at 0x...0088 reverts (JSON-RPC error code 3), every other request succeeds.
    """

    CONTRACT = "0x0000000000000000000000000000000000000088"

    def replay_source(self):
        text = (ROOT / "ci" / "pgo-train.sh").read_text()
        m = re.search(r"python3 - \"\$corpus\" \"\$port\" \"\$rounds\" \"\$node_pid\" <<'PY'[^\n]*\n(.*?)\nPY\n", text, re.S)
        self.assertIsNotNone(m, "replay block not found in ci/pgo-train.sh")
        return m.group(1)

    def run_replay(self, corpus):
        import http.server
        import json
        import os
        import sys
        import threading

        contract = self.CONTRACT
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append(req)
                reply = {"jsonrpc": "2.0", "id": req.get("id"), "result": "0x0"}
                if req.get("method") == "eth_call":
                    to = (req["params"][0].get("to") or "").lower()
                    if to == contract:
                        reply = {"jsonrpc": "2.0", "id": req.get("id"),
                                 "error": {"code": 3, "data": "0x", "message": "execution reverted"}}
                    else:
                        reply["result"] = "0x"
                body = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            r = subprocess.run(
                [sys.executable, "-", str(corpus), str(port), "1", str(os.getpid())],
                input=self.replay_source(), capture_output=True, text=True, timeout=60,
            )
        finally:
            server.shutdown()
            server.server_close()
        return r, seen

    def test_pinned_corpus_replays_without_error_replies(self):
        corpus = ROOT / "ci" / "pgo" / "rpc-corpus.jsonl"
        r, seen = self.run_replay(corpus)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        n = sum(1 for l in corpus.read_text().splitlines() if l.strip() and not l.startswith("#"))
        self.assertIn(f"sent {n} requests, 0 error replies", r.stdout)
        self.assertEqual(len(seen), n + 1)  # the eth_blockNumber readiness probe plus the corpus

    def test_replay_fails_on_an_error_reply(self):
        import tempfile

        corpus = ROOT / "ci" / "pgo" / "rpc-corpus.jsonl"
        bad = corpus.read_text() + (
            '{"jsonrpc":"2.0","id":99,"method":"eth_call","params":[{"to":"' + self.CONTRACT + '","data":"0x"},"latest"]}\n'
        )
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "corpus.jsonl"
            path.write_text(bad)
            r, _ = self.run_replay(path)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("1 error replies", r.stdout)
        self.assertIn("got error replies", r.stdout + r.stderr)

if __name__ == "__main__":
    unittest.main()
