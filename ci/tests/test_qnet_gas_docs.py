"""Check the block ranges that give meaning to the price columns in the RPC and EVM tests."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
QNET = json.loads((ROOT / "crates/xone-chainspec/genesis/qnet.json").read_text())["config"]


class QnetGasDocs(unittest.TestCase):
    def test_rpc_boundaries(self):
        page = (ROOT / "docs/rpc/pq.md").read_text()
        core = QNET["pqMeasuredGasBlock"]
        extended = QNET["pqExtendedMeasuredGasBlock"]
        before = f"`{core - 1:#x}` ({core - 1:,})"
        after = f"`{core:#x}` ({core:,})"
        self.assertIn(f"{before} and {after}", page)
        self.assertIn(f"`pqMeasuredGasBlock` at {after}", page)
        self.assertIn(f"`pqExtendedMeasuredGasBlock` at `{extended:#x}` ({extended:,})", page)

    def test_scheme_table_intervals(self):
        table = (ROOT / "spec/consensus/pq-v05-params.md").read_text().split("### 1.3 ")[1].split("### 1.4 ")[0]
        header = next(line for line in table.splitlines() if line.startswith("| `schemeId`"))
        heights = [QNET[key] for key in (
            "pqVerifyExtendedBlock", "pqMeasuredGasBlock", "pqExtendedMeasuredGasBlock", "pqLeanSigV06Block"
        )]
        columns = [cell.strip() for cell in header.strip("|").split("|")]
        self.assertEqual(columns[-3:], [f"{a:,}–{b - 1:,}" for a, b in zip(heights, heights[1:])])
        self.assertIn(f"`pqLeanSigV06Block` at {heights[-1]:,}", table)
        self.assertIsNone(QNET.get("pqLeanSigP2Block"), "Revisit the 0x0018 rejection row")

    def test_benchmark_notes(self):
        notes = (ROOT / "docs/pq/precompile-lab.md").read_text()
        for field in ("pqMeasuredGasBlock", "pqExtendedMeasuredGasBlock"):
            with self.subTest(field=field):
                row = next(line for line in notes.splitlines() if line.startswith(f"- A dedicated fork row `{field}`"))
                self.assertIn(f"`{QNET[field]:,}`", row)
