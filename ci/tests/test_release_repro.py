#!/usr/bin/env python3
"""Unit tests for fixed-path namespace isolation and Rust/C/C++ path remapping in ci/release.sh."""
import json
import os
import shutil
import stat
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE_SH = ROOT / "ci" / "release.sh"


def _has_unshare() -> bool:
    if not shutil.which("unshare"):
        return False
    r = subprocess.run(["unshare", "-r", "-m", "true"], capture_output=True)
    return r.returncode == 0


class ReleaseReproEnvTests(unittest.TestCase):
    def _make_tagged_clone(self, dest: Path) -> Path:
        subprocess.run(["git", "clone", "-q", str(ROOT), str(dest)], check=True)
        shutil.copy2(RELEASE_SH, dest / "ci" / "release.sh")
        g = ["git", "-C", str(dest), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(g + ["add", "ci/release.sh"], check=True)
        subprocess.run(g + ["commit", "-q", "--allow-empty", "-m", "test"], check=True)
        with open(dest / "Cargo.toml", "rb") as fh:
            ver = tomllib.load(fh)["workspace"]["package"]["version"]
        subprocess.run(g + ["tag", "-f", f"v{ver}"], check=True)
        return dest

    def _make_stub_bin(self, stub_dir: Path, dump_file: Path) -> None:
        stub_dir.mkdir(parents=True, exist_ok=True)
        # Stub cargo-zigbuild, zig, cargo-auditable, cargo-cyclonedx so release.sh reaches the build step
        # and dumps the compiler environment into dump_file, then exits cleanly with a sentinel code.
        for name in ("cargo-zigbuild", "zig", "cargo-auditable", "cargo-cyclonedx"):
            p = stub_dir / name
            p.write_text("#!/usr/bin/env bash\necho 'cargo-zigbuild 0.23.0'\n")
            p.chmod(p.stat().st_mode | stat.S_IEXEC)
        cargo = stub_dir / "cargo"
        cargo.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "keys = [\n"
            "  'CARGO_HOME', 'CARGO_TARGET_DIR', 'RUSTUP_HOME', 'RUSTFLAGS',\n"
            "  'CFLAGS', 'CXXFLAGS', 'TARGET_CFLAGS', 'TARGET_CXXFLAGS',\n"
            "  'CFLAGS_x86_64_unknown_linux_musl', 'CXXFLAGS_x86_64_unknown_linux_musl',\n"
            "  'CFLAGS_aarch64_unknown_linux_musl', 'CXXFLAGS_aarch64_unknown_linux_musl',\n"
            "  'CARGO_ZIGBUILD_CACHE_DIR', 'ZIG_GLOBAL_CACHE_DIR', 'TMPDIR', 'XONE_RELEASE_IN_NS',\n"
            "]\n"
            "data = {'pwd': os.getcwd(), 'argv': sys.argv[1:], 'env': {k: os.environ.get(k, '') for k in keys}}\n"
            f"with open({str(dump_file)!r}, 'w', encoding='utf-8') as fh:\n"
            "    json.dump(data, fh, indent=2, sort_keys=True)\n"
            "sys.exit(42)\n"
        )
        cargo.chmod(cargo.stat().st_mode | stat.S_IEXEC)

    def _run_to_cargo(self, repo: Path, dist: Path, stub_dir: Path, extra_env: dict):
        env = os.environ.copy()
        for k in (
            "CARGO_TARGET_DIR", "CFLAGS", "CXXFLAGS", "TARGET_CFLAGS", "TARGET_CXXFLAGS",
            "CFLAGS_x86_64_unknown_linux_musl", "CXXFLAGS_x86_64_unknown_linux_musl",
            "CFLAGS_aarch64_unknown_linux_musl", "CXXFLAGS_aarch64_unknown_linux_musl",
            "XONE_RELEASE_IN_NS", "XONE_RELEASE_NO_NS", "XONE_RELEASE_TEST_MODE",
        ):
            env.pop(k, None)
        env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"
        env.update({
            "XONE_DRY_RUN": "1",
            "XONE_UNSIGNED": "1",
            "XONE_DIST": str(dist),
            "XONE_TARGETS": "x86_64-unknown-linux-musl aarch64-unknown-linux-musl",
        })
        env.update(extra_env)
        return subprocess.run(["bash", "ci/release.sh"], cwd=repo, env=env, capture_output=True, text=True)

    @unittest.skipUnless(_has_unshare(), "unshare -r -m not available")
    def test_two_different_dirs_see_identical_fixed_paths_and_remap_flags(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo_a = self._make_tagged_clone(tmp / "a")
            repo_b = self._make_tagged_clone(tmp / "much-longer-checkout-path-b" / "src")
            cargo_a = tmp / "cargo-a"
            cargo_b = tmp / "different-cargo-home-b"
            tgt_a = tmp / "tgt-a"
            tgt_b = tmp / "different-target-b"
            dump_a = tmp / "dump-a.json"
            dump_b = tmp / "dump-b.json"
            stub_a = tmp / "stub-a"
            stub_b = tmp / "stub-b"
            self._make_stub_bin(stub_a, dump_a)
            self._make_stub_bin(stub_b, dump_b)

            ra = self._run_to_cargo(repo_a, tmp / "dist-a", stub_a, {
                "CARGO_HOME": str(cargo_a),
                "CARGO_TARGET_DIR": str(tgt_a),
            })
            rb = self._run_to_cargo(repo_b, tmp / "dist-b", stub_b, {
                "CARGO_HOME": str(cargo_b),
                "CARGO_TARGET_DIR": str(tgt_b),
            })
            self.assertEqual(ra.returncode, 42, f"A failed before cargo: {ra.stderr}")
            self.assertEqual(rb.returncode, 42, f"B failed before cargo: {rb.stderr}")

            da = json.loads(dump_a.read_text())
            db = json.loads(dump_b.read_text())

            self.assertEqual(da["pwd"], db["pwd"])
            self.assertEqual(da["pwd"], "/tmp/xone-release-build/src")
            self.assertEqual(da["env"]["XONE_RELEASE_IN_NS"], "1")
            self.assertEqual(da["env"], db["env"])

            rf = da["env"]["RUSTFLAGS"]
            self.assertIn("--remap-path-prefix=/tmp/xone-release-build/src=/build", rf)
            self.assertIn("--remap-path-prefix=/tmp/xone-release-build/cargo=/cargo", rf)
            self.assertIn("=/rustc", rf)
            self.assertIn("-C link-arg=-Wl,--build-id=none", rf)

            for k in (
                "CFLAGS", "CXXFLAGS", "TARGET_CFLAGS", "TARGET_CXXFLAGS",
                "CFLAGS_x86_64_unknown_linux_musl", "CXXFLAGS_x86_64_unknown_linux_musl",
                "CFLAGS_aarch64_unknown_linux_musl", "CXXFLAGS_aarch64_unknown_linux_musl",
            ):
                val = da["env"][k]
                self.assertIn("-ffile-prefix-map=/tmp/xone-release-build/src=/build", val, k)
                self.assertIn("-ffile-prefix-map=/tmp/xone-release-build/cargo=/cargo", val, k)
                self.assertIn("-fdebug-prefix-map=/tmp/xone-release-build/src=/build", val, k)
                self.assertIn("-fdebug-prefix-map=/tmp/xone-release-build/cargo=/cargo", val, k)

    def test_no_ns_opt_out_keeps_host_checkout_and_still_remaps(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = self._make_tagged_clone(tmp / "plain")
            dump = tmp / "dump.json"
            stub = tmp / "stub"
            self._make_stub_bin(stub, dump)
            r = self._run_to_cargo(repo, tmp / "dist", stub, {"XONE_RELEASE_NO_NS": "1"})
            self.assertEqual(r.returncode, 42, f"failed before cargo: {r.stderr}")
            d = json.loads(dump.read_text())
            self.assertEqual(Path(d["pwd"]).resolve(), repo.resolve())
            self.assertEqual(d["env"]["XONE_RELEASE_IN_NS"], "")
            self.assertIn(f"--remap-path-prefix={d['pwd']}=/build", d["env"]["RUSTFLAGS"])
            self.assertIn(f"-ffile-prefix-map={d['pwd']}=/build", d["env"]["CFLAGS_x86_64_unknown_linux_musl"])


if __name__ == "__main__":
    unittest.main()
