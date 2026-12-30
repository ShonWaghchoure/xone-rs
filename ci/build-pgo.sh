#!/usr/bin/env bash
# Reproducible two-pass profile-guided optimization (PGO) build of the xone release binary.
#   ci/build-pgo.sh              # pass 1 instrumented build, training, merge, pass 2 PGO build, manifest
#   ci/build-pgo.sh --repro      # also build pass 2 again from the merged profile and compare SHA-256
#   ci/build-pgo.sh --smoke      # crate-level check of instrument -> merge -> profile-use, no node build
#   ci/build-pgo.sh --profile maxperf
#   ci/build-pgo.sh --bolt       # also run llvm-bolt post-link layout optimization (opt-in)
#   ci/build-pgo.sh --snap-corpus <file> --snap-pins <file> [--snap-network <net>]
# Output: $XONE_PGO_OUT (default dist/pgo): xone-pgo, merged.profdata, manifest.txt, profraw/, train.log.
# The instrumented binary stays in its own target directory, never in target/release.
# Both passes use the default features (jemalloc) and the same path remapping and
# SOURCE_DATE_EPOCH as ci/repro-check.sh. Needs the llvm-tools component of the pinned
# toolchain (rustup component add llvm-tools), or LLVM_PROFDATA=<path to llvm-profdata>.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(pwd)

profile=release
repro=0
smoke=0
bolt=0
snap_corpus=${XONE_PGO_SNAP_CORPUS:-}
snap_pins=${XONE_PGO_SNAP_PINS:-}
snap_network=${XONE_PGO_SNAP_NETWORK:-}
while [ $# -gt 0 ]; do
  case "$1" in
    --repro) repro=1 ;;
    --smoke) smoke=1 ;;
    --bolt) bolt=1 ;;
    --profile) shift; profile=${1:?--profile needs a name} ;;
    --profile=*) profile=${1#--profile=} ;;
    --snap-corpus) shift; snap_corpus=${1:?--snap-corpus needs a path} ;;
    --snap-corpus=*) snap_corpus=${1#--snap-corpus=} ;;
    --snap-pins) shift; snap_pins=${1:?--snap-pins needs a path} ;;
    --snap-pins=*) snap_pins=${1#--snap-pins=} ;;
    --snap-network) shift; snap_network=${1:?--snap-network needs a name} ;;
    --snap-network=*) snap_network=${1#--snap-network=} ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
if [ -n "$snap_corpus" ]; then
  [ -r "$snap_corpus" ] || { echo "build-pgo: --snap-corpus not readable: $snap_corpus" >&2; exit 2; }
  [ -n "$snap_pins" ] && [ -r "$snap_pins" ] || { echo "build-pgo: --snap-corpus requires readable --snap-pins" >&2; exit 2; }
  snap_corpus=$(realpath "$snap_corpus")
  snap_pins=$(realpath "$snap_pins")
fi
case "$profile" in
  release|maxperf) ;;
  *) echo "build-pgo: --profile must be release or maxperf" >&2; exit 2 ;;
esac

bolt_bin=""
if [ "$bolt" -eq 1 ]; then
  bolt_bin=${LLVM_BOLT:-$(command -v llvm-bolt 2>/dev/null || true)}
  if [ -z "$bolt_bin" ] || [ ! -x "$bolt_bin" ]; then
    echo "build-pgo: --bolt requires llvm-bolt on PATH or LLVM_BOLT=<path>" >&2
    exit 2
  fi
fi

host=$(rustc -vV | sed -n 's/^host: //p')
sysroot=$(rustc --print sysroot)
find_profdata() {
  if [ -n "${LLVM_PROFDATA:-}" ]; then
    echo "$LLVM_PROFDATA"; return
  fi
  local bundled="$sysroot/lib/rustlib/$host/bin/llvm-profdata"
  if [ -x "$bundled" ]; then
    echo "$bundled"; return
  fi
  command -v llvm-profdata 2>/dev/null || true
}
profdata=$(find_profdata)
if [ -z "$profdata" ] || [ ! -x "$profdata" ]; then
  echo "build-pgo: llvm-profdata not found; run: rustup component add llvm-tools" >&2
  exit 2
fi

# The toolchain llvm-profdata prints "LLVM version 23.1.5-..." without a colon; other builds
# print "LLVM version: 23.1.5". Accept both, and fail if no version is found.
profdata_version() {
  local v
  v=$("$profdata" --version | sed -n 's/^ *LLVM version:\{0,1\} *//p' | head -n 1)
  if [ -z "$v" ]; then
    echo "build-pgo: could not read the LLVM version from $profdata --version" >&2
    return 1
  fi
  printf '%s\n' "$v"
}

# Merge and prove the tool reads this compiler's raw profile format: an older llvm-profdata
# skips every file with a version mismatch and writes nothing.
merge_profiles() { # out-file raw-dir
  local out=$1 dir=$2
  local raws=()
  while IFS= read -r f; do raws+=("$f"); done < <(find "$dir" -name "train-*.profraw" -size +0 | LC_ALL=C sort)
  [ ${#raws[@]} -gt 0 ] || { echo "build-pgo: no raw profiles in $dir" >&2; return 1; }
  "$profdata" merge -sparse -o "$out" "${raws[@]}"
  [ -s "$out" ] || { echo "build-pgo: $profdata wrote no merged profile" >&2; return 1; }
}

# Merge all non-empty BOLT profile files written across multi-process training phases
# (block import, RPC server, snap-sync/bootstrap export+import+check-db).
merge_bolt_profiles() { # out-file bolt-dir
  local out=$1 dir=$2
  local fdatas=()
  while IFS= read -r f; do fdatas+=("$f"); done < <(find "$dir" -name "bolt.fdata*" -size +0 | LC_ALL=C sort)
  [ ${#fdatas[@]} -gt 0 ] || { echo "build-pgo: llvm-bolt instrumentation produced no profile data" >&2; return 1; }
  bolt_prof_files=${#fdatas[@]}
  if [ "${#fdatas[@]}" -eq 1 ]; then
    cp -f "${fdatas[0]}" "$out"
  else
    local mbin=${MERGE_FDATA:-$(command -v merge-fdata 2>/dev/null || true)}
    if [ -z "$mbin" ] && [ -n "$bolt_bin" ] && [ -x "$(dirname "$bolt_bin")/merge-fdata" ]; then
      mbin="$(dirname "$bolt_bin")/merge-fdata"
    fi
    [ -n "$mbin" ] && [ -x "$mbin" ] || {
      echo "build-pgo: ${#fdatas[@]} BOLT profile files found; merge-fdata is required on PATH or via MERGE_FDATA" >&2
      return 2
    }
    "$mbin" "${fdatas[@]}" -o "$out"
  fi
  [ -s "$out" ] || { echo "build-pgo: merged BOLT profile is empty" >&2; return 1; }
}

if [ "$smoke" -eq 1 ]; then
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  cat > "$work/smoke.rs" <<'RS'
fn hot(mut a: u64, n: u64) -> u64 { let mut i = 0; while i < n { a = a.wrapping_mul(6364136223846793005).wrapping_add(i ^ 0x9e37); i += 1; } a }
fn cold(a: u64) -> u64 { a.rotate_left(13) ^ 0xd1b5 }
fn main() { let mut s = 0u64; for i in 0..20_000u64 { s ^= hot(i, 64); } if s == 1 { s = cold(s); } println!("{s}"); }
RS
  rustc -C opt-level=2 -C profile-generate="$work/prof" "$work/smoke.rs" -o "$work/smoke-instr"
  LLVM_PROFILE_FILE="$work/prof/train-smoke-%p-%m.profraw" "$work/smoke-instr" > "$work/a"
  merge_profiles "$work/merged.profdata" "$work/prof"
  rustc -C opt-level=2 -C profile-use="$work/merged.profdata" "$work/smoke.rs" -o "$work/smoke-pgo" 2> "$work/use.log"
  "$work/smoke-pgo" > "$work/b"
  cmp "$work/a" "$work/b"
  rustc -C opt-level=2 -C profile-use="$work/merged.profdata" "$work/smoke.rs" -o "$work/smoke-pgo-2"
  "$work/smoke-pgo-2" > "$work/c"
  cmp "$work/a" "$work/c"
  echo "build-pgo: smoke PASS (llvm-profdata LLVM $(profdata_version))"
  exit 0
fi

out=${XONE_PGO_OUT:-dist/pgo}
mkdir -p "$out"
out=$(realpath "$out")
target=${CARGO_TARGET_DIR:-$root/target}
target=$(realpath -m "$target")
prof="$out/profraw"
rm -rf "$prof"
mkdir -p "$prof"

commit=$(git rev-parse HEAD)
sde=$(git log -1 --format=%ct HEAD)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
base_flags="--remap-path-prefix=$root=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc -C link-arg=-Wl,--build-id=none"
gen_flags="$base_flags -Cprofile-generate=$prof"
use_flags="$base_flags -Cprofile-use=$out/merged.profdata -Cllvm-args=-pgo-warn-missing-function"
if [ "$bolt" -eq 1 ]; then
  use_flags="$use_flags -C strip=none -C link-arg=-Wl,--emit-relocs"
fi
profile_dir=$profile

export SOURCE_DATE_EPOCH=$sde CARGO_INCREMENTAL=0
# Build scripts and proc macros are instrumented too and write default_*.profraw when they run.
# Send those to a scratch directory; training writes train-*.profraw into $prof.
mkdir -p "$target/pgo-build-profraw"
export LLVM_PROFILE_FILE="$target/pgo-build-profraw/default_%m.profraw"

echo "build-pgo: pass 1, instrumented $profile build"
RUSTFLAGS="$gen_flags" cargo build --profile "$profile" --locked -p xone --target-dir "$target/pgo-instrumented"
instr="$target/pgo-instrumented/$profile_dir/xone"
cp -f "$instr" "$out/xone-instrumented"

echo "build-pgo: training"
XONE_PGO_SNAP_CORPUS="$snap_corpus" XONE_PGO_SNAP_PINS="$snap_pins" XONE_PGO_SNAP_NETWORK="$snap_network" \
  ci/pgo-train.sh "$out/xone-instrumented" "$prof"

echo "build-pgo: merge"
merge_profiles "$out/merged.profdata" "$prof"

echo "build-pgo: pass 2, PGO $profile build"
RUSTFLAGS="$use_flags" cargo build --profile "$profile" --locked -p xone --target-dir "$target/pgo-optimized" 2> "$out/pass2.log"
cat "$out/pass2.log" >&2
cp -f "$target/pgo-optimized/$profile_dir/xone" "$out/xone-pgo"
missing=$(grep -c 'no profile data available for function' "$out/pass2.log" || true)
bolt_version=""
bolt_prof_sha=""
bolt_prof_files=0
pre_strip_sha=""
pre_strip_bytes=""
post_strip_sha=""
post_strip_bytes=""
if [ "$bolt" -eq 1 ]; then
  echo "build-pgo: pass 3, llvm-bolt instrumentation and post-link layout optimization"
  bolt_dir="$out/bolt"
  rm -rf "$bolt_dir" && mkdir -p "$bolt_dir"
  bolt_version=$("$bolt_bin" --version | head -n 1)
  "$bolt_bin" "$out/xone-pgo" -instrument --instrumentation-file-append-pid     --instrumentation-file="$bolt_dir/bolt.fdata" -o "$bolt_dir/xone-bolt-instr"
  XONE_PGO_SNAP_CORPUS="$snap_corpus" XONE_PGO_SNAP_PINS="$snap_pins" XONE_PGO_SNAP_NETWORK="$snap_network" \
    ci/pgo-train.sh "$bolt_dir/xone-bolt-instr" "$bolt_dir/profraw"
  merge_bolt_profiles "$out/bolt.fdata" "$bolt_dir"
  bolt_prof_sha=$(sha256sum "$out/bolt.fdata" | cut -d' ' -f1)
  "$bolt_bin" "$out/xone-pgo" -o "$out/xone-pgo-bolt-unstripped" -data="$out/bolt.fdata"     --reorder-blocks=ext-tsp --reorder-functions=cdsort --split-functions --split-all-cold --split-eh --dyno-stats
  pre_strip_sha=$(sha256sum "$out/xone-pgo-bolt-unstripped" | cut -d' ' -f1)
  pre_strip_bytes=$(stat -c %s "$out/xone-pgo-bolt-unstripped")
  cp -f "$out/xone-pgo-bolt-unstripped" "$out/xone-pgo-bolt"
  strip_bin=$(command -v llvm-strip 2>/dev/null || command -v strip 2>/dev/null || true)
  [ -n "$strip_bin" ] || { echo "build-pgo: strip/llvm-strip not found" >&2; exit 2; }
  "$strip_bin" --strip-all "$out/xone-pgo-bolt"
  post_strip_sha=$(sha256sum "$out/xone-pgo-bolt" | cut -d' ' -f1)
  post_strip_bytes=$(stat -c %s "$out/xone-pgo-bolt")
fi

bin_sha=$(sha256sum "$out/xone-pgo" | cut -d' ' -f1)
{
  echo "commit=$commit"
  echo "rustc=$(rustc --version)"
  echo "llvm_profdata_llvm=$(profdata_version)"
  echo "target=$host"
  echo "profile=$profile"
  echo "features=default"
  echo "source_date_epoch=$sde"
  echo "pass1_rustflags=${gen_flags//$prof/<profraw-dir>}"
  echo "pass2_rustflags=${use_flags//$out/<out-dir>}"
  if [ "$bolt" -eq 1 ]; then
    echo "bolt_version=$bolt_version"
    echo "bolt_profile_files=$bolt_prof_files"
    echo "bolt_profile_sha256=$bolt_prof_sha"
    echo "bolt_pre_strip_sha256=$pre_strip_sha"
    echo "bolt_pre_strip_bytes=$pre_strip_bytes"
    echo "bolt_post_strip_sha256=$post_strip_sha"
    echo "bolt_post_strip_bytes=$post_strip_bytes"
  fi
  while read -r kind path net _rest; do
    case "${kind:-}" in ''|'#'*) continue ;; esac
    if [ "$kind" = blocks ]; then
      echo "training_blocks=$path"
      echo "training_network=$net"
    else
      echo "training_$kind=$path"
    fi
    echo "training_${kind}_sha256=$(sha256sum "$path" | cut -d' ' -f1)"
  done < ci/pgo/training-inputs.sha256
  echo "training_snap_phase=$([ "${XONE_PGO_SNAP_SKIP:-0}" = "1" ] && echo skipped || echo enabled)"
  if [ -n "$snap_corpus" ]; then
    echo "training_snap_corpus=$snap_corpus"
    echo "training_snap_corpus_sha256=$(sha256sum "$snap_corpus" | cut -d' ' -f1)"
  fi
  echo "merged_profile_sha256=$(sha256sum "$out/merged.profdata" | cut -d' ' -f1)"
  echo "functions_without_profile=$missing"
  echo "binary_sha256=$bin_sha"
} > "$out/manifest.txt"
echo "build-pgo: wrote $out/xone-pgo and $out/manifest.txt"

if [ "$repro" -eq 1 ]; then
  echo "build-pgo: pass 2 again from the merged profile"
  rm -rf "$target/pgo-optimized-repro"
  RUSTFLAGS="$use_flags" cargo build --profile "$profile" --locked -p xone --target-dir "$target/pgo-optimized-repro" 2> "$out/pass2-repro.log"
  again=$(sha256sum "$target/pgo-optimized-repro/$profile_dir/xone" | cut -d' ' -f1)
  echo "binary_sha256_rebuild=$again" >> "$out/manifest.txt"
  if [ "$again" = "$bin_sha" ]; then
    echo "reproducible=yes" >> "$out/manifest.txt"
    echo "build-pgo: repro PASS $bin_sha"
  else
    echo "reproducible=no" >> "$out/manifest.txt"
    echo "build-pgo: repro FAIL $bin_sha != $again" >&2
    exit 1
  fi
fi
