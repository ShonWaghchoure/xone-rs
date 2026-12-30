"""Check the Stage 4 submission matrix and the separate block validation schedule.

The pool applies the stage rule to the next block. The executor also requires the block
freeze row. A pool refusal alone does not establish that a historical block is invalid.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs/ops/pq-v05-stage1-4-manual-testing.md"
HYBRID = ROOT / "crates/xone-executor/src/hybrid.rs"
POOL_ERRORS = ROOT / "crates/xone-builder/src/txpool/mod.rs"
FRAME_CLAIM = ROOT / "crates/xone-evm/src/frame_claim.rs"


def section(text, number):
    """The body of `## <number>. ...` up to the next level-2 heading."""
    m = re.search(rf"^## {number}\. .*?(?=^## |\Z)", text, re.S | re.M)
    if m is None:
        raise AssertionError(f"the guide has no section {number}")
    return m.group(0)


def frozen_message(ty):
    """The pool's `EcdsaFrozen` display text for type `ty`."""
    src = POOL_ERRORS.read_text()
    m = re.search(r'#\[error\("([^"]*)"\)\]\s*EcdsaFrozen\(u8\)', src)
    if m is None:
        raise AssertionError("no EcdsaFrozen error in the txpool")
    template = m.group(1)
    if "{0:02x}" not in template:
        raise AssertionError(f"unexpected EcdsaFrozen format: {template}")
    return template.replace("{0:02x}", f"{ty:02x}")


class Stage4GuideMatchesTheFreeze(unittest.TestCase):
    def setUp(self):
        self.guide = GUIDE.read_text()
        self.s9 = section(self.guide, 9)

    def test_freeze_schedule_matches_qnet(self):
        config = json.loads((ROOT / "crates/xone-chainspec/genesis/qnet.json").read_text())["config"]
        for layer, field in (
            ("Pool admission", "pqV05Stage3Block"),
            ("Block validation", "pqEcdsaFreezeBlock"),
            ("Frame approval", "pqFrameEcdsaFreezeBlock"),
        ):
            with self.subTest(layer=layer):
                height = config.get(field)
                value = "unset" if height is None else str(height)
                self.assertIn(f"| {layer} | `{field}` | `{value}` |", self.s9.splitlines())

    def test_the_freeze_still_covers_types_0_to_4(self):
        src = HYBRID.read_text()
        body = src[src.index("pub fn refuses_ecdsa_frozen"):]
        body = body[: body.index("\n}\n")]
        # if this predicate changes, section 9 of the guide must be revisited with it
        self.assertIn("ecdsa_freeze && ty <= 4", body)
        self.assertIn("sign_tx && validator_0x88::candidate_owner", body)

    def test_section_9_quotes_the_refusal_for_each_frozen_type(self):
        # type 0x03 is refused earlier by the XDC type gate, so it is not required here
        for ty in (0, 1, 2, 4):
            msg = frozen_message(ty)
            self.assertTrue(msg in self.s9, f"section 9 does not quote `{msg}`")
        self.assertTrue("pqV05Stage3Block" in self.s9, "section 9 does not name pqV05Stage3Block")

    def test_no_classical_type_passes_in_the_stage_4_matrix(self):
        bad = []
        for line in self.s9.splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) < 3 or not line.lstrip().startswith("|"):
                continue
            if re.fullmatch(r"`0x0[0-4]`", cells[1]) and re.match(r"\**pass", cells[2], re.I):
                bad.append(line.strip())
        self.assertFalse(bad, "classical types are frozen in Stage 3/4:\n" + "\n".join(bad))

    def test_no_line_says_user_ecdsa_works_in_stage_4(self):
        for phrase in ("not user EOA ECDSA", "succeed in Stage 4"):
            self.assertFalse(phrase in self.guide, f"the guide still says `{phrase}`")

    def test_section_9_names_the_frame_path_and_its_verifier(self):
        src = FRAME_CLAIM.read_text()
        m = re.search(r'pub const LEANSPHINCS_VERIFIER: Address = address!\("0+([0-9a-f]+)"\)', src)
        self.assertIsNotNone(m)
        self.assertTrue(f"0x{m.group(1)}" in self.s9, f"section 9 does not name verifier 0x{m.group(1)}")
        self.assertTrue("`0x06`" in self.s9, "section 9 does not name type `0x06`")


if __name__ == "__main__":
    unittest.main()
