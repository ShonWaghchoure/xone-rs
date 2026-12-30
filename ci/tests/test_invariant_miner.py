"""Exercise the invariant miner on small rustfmt-style source trees."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

MINER = Path(__file__).resolve().parents[2] / "verify/mine.py"
SITE = "fn site() { value.unwrap(); }\n"


class InvariantMiner(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "crates/example/src"
            for name, text in files.items():
                path = src / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            out = Path(tmp) / "sites.json"
            run = subprocess.run(
                [sys.executable, "-I", MINER, "crates"], cwd=tmp, check=True,
                env={**os.environ, "XONE_MINE_OUT": str(out)}, capture_output=True, text=True,
            )
            sites = json.loads(out.read_text())
            self.assertEqual(int(run.stdout.splitlines()[-1].split()[1]),
                             sum(kind == "unwrap" for kind, *_ in sites))
            return sorted((path.removeprefix("crates/example/src/"), line) for _, path, line, _ in sites)

    def test_external_paths_and_descendants(self):
        self.assertEqual(self.scan({
            "lib.rs": "mod pool;\nmod production_tests;\n",
            "pool.rs": '#[cfg(test)]\n#[path = "pool_cases.rs"]\npub(crate) mod cases;\n' + SITE,
            "pool_cases.rs": '#[path = "helpers.rs"]\nmod helpers;\n' + SITE,
            "helpers.rs": SITE,
            "production_tests.rs": SITE,
        }), [("pool.rs", 4), ("production_tests.rs", 1)])

    def test_default_paths_and_shared_module(self):
        self.assertEqual(self.scan({
            "lib.rs": '#[cfg(test)]\nmod fixtures;\nmod live;\nmod shared;\n',
            "fixtures/mod.rs": 'mod inside;\n#[path = "../shared.rs"]\nmod shared;\n' + SITE,
            "fixtures/inside.rs": SITE,
            "shared.rs": SITE,
            "live.rs": '#[cfg(all(test, unix))]\nmod cases;\n' + SITE,
            "live/cases.rs": SITE,
        }), [("live.rs", 3), ("shared.rs", 1)])

    def test_inline_gates_end_at_the_item(self):
        self.assertEqual(self.scan({"lib.rs": """#[cfg(test)]
const CHECK: u8 = VALUES[0];
fn live() { value.unwrap(); }
#[cfg(kani)]
mod harness {
    fn proof() { assert!(true); }
}
#[cfg(test)]
#[allow(dead_code)]
fn check(
    arg: Option<u8>,
) {
    arg.unwrap();
}
fn after() {
    #[cfg(test)]
    check(None);
    value.unwrap();
}
"""}), [("lib.rs", 3), ("lib.rs", 18)])

    def test_feature_enabled_items_stay_visible(self):
        self.assertEqual(self.scan({
            "lib.rs": '#[cfg(any(test, feature = "testkit"))]\n' + SITE + 'mod testsupport;\n',
            "testsupport/mod.rs": SITE,
            "tests/only.rs": SITE,
            "benches/only.rs": SITE,
        }), [("lib.rs", 2), ("testsupport/mod.rs", 1)])

    def test_multiline_attributes_and_unindented_literal_in_test_block(self):
        self.assertEqual(self.scan({"lib.rs": '''#[cfg(test)]
#[allow(
    dead_code,
)]
mod tests {
    const DATA: &str = r#"
key = true
"#;
    fn hidden() { value.unwrap(); }
}
fn live() { value.unwrap(); }
'''}), [("lib.rs", 11)])

    def test_shared_source_has_a_live_path(self):
        self.assertEqual(self.scan({
            "lib.rs": '#[cfg(test)] mod private;\n#[cfg(test)]\n#[path = "shared.rs"]\nmod copy;\nmod shared;\n',
            "private.rs": SITE,
            "shared.rs": SITE,
        }), [("shared.rs", 1)])

    def test_gated_fields_and_methods_in_an_impl(self):
        self.assertEqual(self.scan({"lib.rs": """struct State {
    #[cfg(test)]
    buffer: [u8; 16],
    live: [u8; 16],
}
impl State {
    #[cfg(test)]
    fn check(&self) {
        assert!(self.buffer[0] == 0);
    }
    fn first(&self) -> u8 {
        self.live[0]
    }
}
"""}), [("lib.rs", 12)])
