"""The release-export gate scans public code and docs, and leaves out unpublished paths only."""
import os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci" / "check-public-export.py"


class PublicExportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.git("init", "-q")
        self.write("ci/public-snapshot-exclude.txt", "docs/plans/\ncrates/*/tests/revert_mutants*.rs\n")
        self.write("README.md", "Public text.\n")

    def git(self, *args):
        env = dict(os.environ, GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.org",
                   GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.org")
        subprocess.check_call(["git", "-C", str(self.root), *args], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def write(self, name, text):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def run_gate(self):
        self.git("add", "-A")
        self.git("-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "fixture")
        return subprocess.run([sys.executable, "-I", str(SCRIPT), "--root", str(self.root)],
                              capture_output=True, text=True)

    def test_unpublished_paths_are_left_out(self):
        self.write("docs/plans/plan.md", "Private " + "#" + "1234\n")
        self.write("crates/a/tests/revert_mutants_a.rs", "// " + "#" + "1234\n")
        self.write("conformance/hive/results/run.txt", "#" + "1234\n")
        self.write("ops/update-private.sh", "#" + "1234\n")
        r = self.run_gate()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_private_reference_in_public_code_fails(self):
        self.write("crates/a/tests/other.rs", "// " + "#" + "1234\n")
        r = self.run_gate()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/a/tests/other.rs", r.stdout)

    def test_uncommitted_change_is_scanned(self):
        self.assertEqual(self.run_gate().returncode, 0)
        self.write("README.md", "Private " + "#" + "4321\n")
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), "--root", str(self.root)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_missing_exclusion_list_fails(self):
        (self.root / "ci/public-snapshot-exclude.txt").unlink()
        r = self.run_gate()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
