"""Keep the shared PQ guide tied to the current QNet genesis across chain ID resets."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GENESIS = ROOT / "crates/xone-chainspec/genesis"


class QnetSchedule(unittest.TestCase):
    def test_guide_matches_built_in_qnet(self):
        config = json.loads((GENESIS / "qnet.json").read_text())["config"]
        qnet = json.loads((GENESIS / "qnet-forks.json").read_text())["networks"]["qnet"]
        guide = (ROOT / "docs/pq/README.md").read_text()
        _, heading, rest = guide.partition("## QNet schedule\n")
        self.assertTrue(heading, "missing QNet schedule")
        schedule = rest.split("\n## ", 1)[0]
        self.assertIn(qnet["genesis"]["hash"][:10], schedule)

        fields = (
            "pqBlock", "pqConsensusBlock", "pqMeasuredGasBlock",
            "pqV06SidecarBlock", "pqV06SealProofBlock", "pqLeanSigV06Block",
            "pqTxBlock",
        )
        rows = re.findall(r"^\| `(pq\w*Block)` \| ([^|]+) \|", schedule, re.M)
        self.assertCountEqual([key for key, _ in rows], fields)
        for key, value in rows:
            with self.subTest(key=key):
                height = config.get(key)
                self.assertEqual(value, "unset" if height is None else f"{height:,}")
