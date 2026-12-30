#!/usr/bin/env python3
"""Unit tests for opt-in PGO / llvm-bolt release path (XONE_RELEASE_OPT) and build-pgo.sh --bolt."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE_SH = ROOT / 'ci' / 'release.sh'
BUILD_PGO_SH = ROOT / 'ci' / 'build-pgo.sh'


class ReleaseOptTests(unittest.TestCase):
    def _make_tagged_clone(self, tmp: Path) -> Path:
        repo = tmp / 'repo'
        subprocess.run(['git', 'clone', '-q', str(ROOT), str(repo)], check=True)
        for rel in ('ci/release.sh', 'ci/build-pgo.sh', 'docs/ops/release-builds.md'):
            shutil.copy2(ROOT / rel, repo / rel)
        g = ['git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
        subprocess.run(g + ['add', '-A'], check=True)
        subprocess.run(g + ['commit', '-q', '--allow-empty', '-m', 'test'], check=True)
        import tomllib
        with open(repo / 'Cargo.toml', 'rb') as fh:
            ver = tomllib.load(fh)['workspace']['package']['version']
        subprocess.run(g + ['tag', '-f', f'v{ver}'], check=True)
        return repo

    def _run_release(self, repo: Path, dist: Path, extra_env: dict):
        env = os.environ.copy()
        for k in ('XONE_RELEASE_OPT', 'XONE_PGO_PROFILE', 'XONE_BOLT_PROFILE', 'LLVM_BOLT', 'XONE_TARGETS'):
            env.pop(k, None)
        env.update({'XONE_DRY_RUN': '1', 'XONE_UNSIGNED': '1', 'XONE_DIST': str(dist)})
        env.update(extra_env)
        return subprocess.run(['bash', 'ci/release.sh'], cwd=repo, env=env, capture_output=True, text=True)

    def test_default_release_script_keeps_rustflags_guard_and_opt_in_disabled(self):
        text = RELEASE_SH.read_text()
        self.assertIn('RELEASE_OPT="${XONE_RELEASE_OPT:-}"', text)
        self.assertIn('RUSTFLAGS changed since the build step', text)
        self.assertIn('xone:releaseOpt', text)
        self.assertIn('if e.get("RELEASE_OPT") else {}', text)

    def test_unknown_release_opt_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = self._make_tagged_clone(tmp)
            r = self._run_release(repo, tmp / 'dist', {'XONE_RELEASE_OPT': 'bogus'})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('unknown XONE_RELEASE_OPT', r.stderr + r.stdout)

    def test_missing_pgo_profile_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = self._make_tagged_clone(tmp)
            r = self._run_release(repo, tmp / 'dist', {
                'XONE_RELEASE_OPT': 'pgo',
                'XONE_TARGETS': 'x86_64-unknown-linux-musl',
            })
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('requires XONE_PGO_PROFILE', r.stderr + r.stdout)

    def test_unsupported_aarch64_target_is_refused_for_opt_in(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = self._make_tagged_clone(tmp)
            prof = tmp / 'merged.profdata'
            prof.write_bytes(b'profdata-stub')
            r = self._run_release(repo, tmp / 'dist', {
                'XONE_RELEASE_OPT': 'pgo',
                'XONE_PGO_PROFILE': str(prof),
                'XONE_TARGETS': 'aarch64-unknown-linux-musl',
            })
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('only supports x86_64-unknown-linux-musl', r.stderr + r.stdout)

    def test_default_release_path_has_no_mode_marker_and_cleans_stale_dist(self):
        text = RELEASE_SH.read_text()
        self.assertNotIn('.release-opt-mode', text)
        self.assertNotIn('refusing to mix', text)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = self._make_tagged_clone(tmp)
            dist = tmp / 'dist'
            dist.mkdir()
            (dist / 'stale-opt-artifact').write_text('pgo')
            r = self._run_release(repo, dist, {'PATH': '/usr/bin:/bin'})
            self.assertNotIn('refusing to mix', r.stderr + r.stdout)
            self.assertNotIn('.release-opt-mode', r.stderr + r.stdout)

    def test_build_pgo_bolt_requires_llvm_bolt_and_emits_relocs(self):
        text = BUILD_PGO_SH.read_text()
        self.assertIn('--bolt', text)
        self.assertIn('-Wl,--emit-relocs', text)
        self.assertIn('bolt_post_strip_sha256', text)
        env = os.environ.copy()
        env['LLVM_BOLT'] = '/nonexistent/llvm-bolt'
        r = subprocess.run(['bash', str(BUILD_PGO_SH), '--bolt'], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('requires llvm-bolt', r.stderr + r.stdout)


    def test_build_pgo_snap_corpus_requires_readable_corpus_and_pins(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            corpus = tmp / 'snap.xsnap'
            corpus.write_bytes(b'stub')
            r1 = subprocess.run(
                ['bash', str(BUILD_PGO_SH), '--snap-corpus', str(tmp / 'missing.xsnap'), '--snap-pins', str(tmp / 'pins')],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertNotEqual(r1.returncode, 0)
            self.assertIn('--snap-corpus not readable', r1.stderr + r1.stdout)
            r2 = subprocess.run(
                ['bash', str(BUILD_PGO_SH), '--snap-corpus', str(corpus)],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn('requires readable --snap-pins', r2.stderr + r2.stdout)

    def test_build_pgo_merges_multiple_bolt_fdata_files(self):
        text = BUILD_PGO_SH.read_text()
        self.assertIn('merge_bolt_profiles()', text)
        self.assertIn('merge-fdata', text)
        self.assertIn('bolt_profile_files=', text)
        start = text.index('merge_bolt_profiles() {')
        end = text.index(chr(10) + 'if [ "$smoke" -eq 1 ]; then', start)
        func_src = text[start:end]
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bdir = tmp / 'bolt'
            bdir.mkdir()
            (bdir / 'bolt.fdata.101').write_text('1 fn_a 10' + chr(10))
            (bdir / 'bolt.fdata.102').write_text('1 fn_b 20' + chr(10))
            out = tmp / 'merged.fdata'
            mock_merge = tmp / 'merge-fdata'
            mock_merge.write_text(
                '#!/usr/bin/env bash' + chr(10) +
                'set -euo pipefail' + chr(10) +
                'out=""' + chr(10) +
                'ins=()' + chr(10) +
                'while [ $# -gt 0 ]; do' + chr(10) +
                '  if [ "$1" = "-o" ]; then shift; out="$1"; else ins+=("$1"); fi' + chr(10) +
                '  shift' + chr(10) +
                'done' + chr(10) +
                'cat "${ins[@]}" > "$out"' + chr(10)
            )
            mock_merge.chmod(0o755)
            script = (
                'set -euo pipefail' + chr(10) +
                'bolt_bin=""' + chr(10) +
                func_src + chr(10) +
                f'merge_bolt_profiles "{out}" "{bdir}"' + chr(10) +
                'echo "COUNT=$bolt_prof_files"' + chr(10)
            )
            env = os.environ.copy()
            env['MERGE_FDATA'] = str(mock_merge)
            r = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertIn('COUNT=2', r.stdout)
            merged = out.read_text()
            self.assertIn('fn_a', merged)
            self.assertIn('fn_b', merged)
            env['MERGE_FDATA'] = '/nonexistent/merge-fdata'
            env['PATH'] = '/usr/bin:/bin'
            r_fail = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True)
            self.assertNotEqual(r_fail.returncode, 0)
            self.assertIn('merge-fdata is required', r_fail.stderr + r_fail.stdout)

    def test_pgo_train_includes_snap_bootstrap_phase_and_validates_external_corpus(self):
        train_sh = ROOT / 'ci' / 'pgo-train.sh'
        t = train_sh.read_text()
        self.assertIn('snapshot export', t)
        self.assertIn('snapshot import', t)
        self.assertIn('check-db --json', t)
        self.assertIn('XONE_PGO_SNAP_CORPUS', t)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fake_bin = tmp / 'xone'
            fake_bin.write_text('#!/bin/sh' + chr(10) + 'exit 0' + chr(10))
            fake_bin.chmod(0o755)
            env = os.environ.copy()
            env['XONE_PGO_SNAP_CORPUS'] = str(tmp / 'does-not-exist.xsnap')
            r = subprocess.run(
                ['bash', str(train_sh), str(fake_bin), str(tmp / 'prof')],
                cwd=ROOT, env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('XONE_PGO_SNAP_CORPUS is not readable', r.stderr + r.stdout)

if __name__ == '__main__':
    unittest.main()
