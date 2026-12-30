#!/usr/bin/env bash
# Offline fixtures of ../notes-watch.sh: curl is replaced by ./fake-curl, no network is used.
# NOTES_SCRIPT=<path> runs another copy of the script (to show that a test fails when its rule is removed).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script=${NOTES_SCRIPT:-$here/../notes-watch.sh}
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin"; ln -s "$here/fake-curl" "$t/bin/curl"
T0=1796000000   # a fixed "now"
fail() { echo "FAIL: $*"; exit 1; }

# fresh <name>: a scratch world with its own fixtures, state and output; sets $f (fixtures) $s (state) $o (records).
fresh() {
  f=$t/$1/fix; s=$t/$1/state.json; o=$t/$1/out
  mkdir -p "$f" "$o"; cp "$here"/fixtures/notes/* "$f"/
}
# run <now>: run the script offline; leaves the exit code in $rc, the record path in $rec.
run() {
  rc=0
  # The real networks.toml lists notes this fixture does not serve. Point at an empty manifest
  # unless a test sets NOTES_MANIFEST_TEST.
  local man=${NOTES_MANIFEST_TEST:-$here/fixtures/notes/empty.toml}
  rec=$(PATH="$t/bin:$PATH" FAKE_NOTES=$f NOTES_MANIFEST="$man" NOTES_STATE=$s NOTES_OUT=$o NOTES_NOW=$1 "$script" 2>"$t/err") || rc=$?
}

# 1. first run: every wanted note is new; the unrelated note is not fetched; the state is saved.
fresh first; run $T0
[ "$rc" = 10 ] || fail "first run rc=$rc"
grep -q '`pq-devnet-3`' "$rec" && grep -q '`client-onboarding`' "$rec" && grep -q '`devnet-11-timing`' "$rec" || fail "first run: missing new note"
grep -q 'hegota' "$rec" && fail "first run: unrelated note listed"
grep -q 'hegota' "$f/calls.log" && fail "first run: unrelated note fetched"
[ "$(jq -r '.notes["devnet-11-timing"].status' "$s")" = 403 ] || fail "403 not saved"
[ "$(jq -r '.notes["pq-devnet-2"].sha256' "$s")" = "$(sha256sum "$f/pq-devnet-2.txt" | cut -d' ' -f1)" ] || fail "sha256 not saved"
echo "ok    notes-watch: first run, filter, state"

# 2. no change an hour later: exit 0, "No change."
run $((T0 + 3600))
[ "$rc" = 0 ] || fail "no-change rc=$rc"
grep -q '^No change\.$' "$rec" || fail "no-change record"
echo "ok    notes-watch: no change"

# 3. a changed note.
echo 'scope: three' >> "$f/pq-devnet-2.txt"; run $((T0 + 7200))
[ "$rc" = 10 ] || fail "changed rc=$rc"
sed -n '/^## Changed notes/,/^## Notes that went from 403/p' "$rec" | grep -q 'pq-devnet-2' || fail "changed note not listed"
grep -q 'pq-devnet-3' <(sed -n '/^## Changed notes/,/^## Notes that went from 403/p' "$rec") && fail "unchanged note listed as changed"
echo "ok    notes-watch: changed note"

# 4. a new note.
jq '.notes += [{"permalink":"daisugi-devnet-1","title":"daisugi-devnet-1 spec","lastchangeAt":"2026-12-09T00:00:00.000Z"}]' "$f/list.json" > "$f/l" && mv "$f/l" "$f/list.json"
echo 'daisugi' > "$f/daisugi-devnet-1.txt"; run $((T0 + 10800))
[ "$rc" = 10 ] || fail "new rc=$rc"
sed -n '/^## New notes/,/^## Changed notes/p' "$rec" | grep -q 'daisugi-devnet-1' || fail "new note not listed"
echo "ok    notes-watch: new note"

# 5. a 403 that became text.
rm "$f/devnet-11-timing.code"; echo 'timing text' > "$f/devnet-11-timing.txt"; run $((T0 + 14400))
[ "$rc" = 10 ] || fail "opened rc=$rc"
sed -n '/^## Notes that went from 403 to text/,/^## Notes that went from text/p' "$rec" | grep -q 'devnet-11-timing' || fail "opened note not listed"
sed -n '/^## New notes/,/^## Changed notes/p' "$rec" | grep -q 'devnet-11-timing' && fail "opened note listed as new"
echo "ok    notes-watch: 403 to text"

# 6. a retried 403 note that is no longer matched by the filter is still fetched.
fresh sticky; run $T0
jq '.notes |= map(select(.permalink != "devnet-11-timing"))' "$f/list.json" > "$f/l" && mv "$f/l" "$f/list.json"
jq '.notes += [{"permalink":"devnet-11-timing","title":"Untitled","lastchangeAt":"2026-09-08T11:43:51.282Z"}]' "$f/list.json" > "$f/l" && mv "$f/l" "$f/list.json"
: > "$f/calls.log"; run $((T0 + 3600))
grep -q 'devnet-11-timing/download' "$f/calls.log" || fail "403 note not retried"
echo "ok    notes-watch: 403 note retried"

# 7. three failed fetches in a row: stop, no fourth fetch, exit 2, notes state untouched.
fresh fail3; run $T0; cp "$s" "$t/before.json"
for n in pq-devnet-3 pq-devnet-2 client-onboarding; do echo 500 > "$f/$n.code"; done
echo 'x' >> "$f/pq-devnet-3.txt"
jq '.notes += [{"permalink":"daisugi-a","title":"a","lastchangeAt":""},{"permalink":"daisugi-b","title":"b","lastchangeAt":""}]' "$f/list.json" > "$f/l" && mv "$f/l" "$f/list.json"
: > "$f/calls.log"; run $((T0 + 3600))
[ "$rc" = 2 ] || fail "three failures rc=$rc"
[ "$(grep -c download "$f/calls.log")" = 3 ] || fail "fetched $(grep -c download "$f/calls.log") notes, wanted 3"
[ "$(jq -c .notes "$s")" = "$(jq -c .notes "$t/before.json")" ] || fail "notes state changed on a stopped run"
grep -q 'Stopped after 3 failed fetches' "$rec" || fail "stop record"
echo "ok    notes-watch: stop after three failures"

# 8. two failures then a success do not stop the run.
fresh fail2; run $T0
echo 500 > "$f/pq-devnet-3.code"; echo 500 > "$f/pq-devnet-2.code"
run $((T0 + 3600))
[ "$rc" != 2 ] || fail "two failures stopped the run"
echo "ok    notes-watch: two failures do not stop"

# 9. a run within the hour: no fetch, exit 3, state kept.
fresh hour; run $T0; cp "$s" "$t/h.json"; : > "$f/calls.log"
run $((T0 + 3599))
[ "$rc" = 3 ] || fail "within-hour rc=$rc"
[ ! -s "$f/calls.log" ] || fail "fetched within the hour"
cmp -s "$s" "$t/h.json" || fail "state changed within the hour"
run $((T0 + 3600))
[ "$rc" != 3 ] || fail "an hour later still refused"
echo "ok    notes-watch: once per hour"

# 10. a failed run also uses up the hour.
fresh failhour; echo 500 > "$f/list.code"; run $T0
[ "$rc" = 2 ] || fail "failed listing rc=$rc"
rm "$f/list.code"; run $((T0 + 60))
[ "$rc" = 3 ] || fail "retry after failed run rc=$rc"
echo "ok    notes-watch: failed run counts for the hour"

# 11. The real manifest adds notes outside the listing filter.
slugs=$("$here/../manifest.py" notes)
for slug in pq-devnet-5 orb-devnet-1 hegota-devnet-0 hegota-devnet-1-draft; do
  grep -Fxq "$slug" <<< "$slugs" || fail "$slug missing from the manifest"
done
fresh manifest
NOTES_MANIFEST_TEST=$here/../networks.toml run $T0
[ "$rc" = 10 ] || fail "real manifest rc=$rc"
[ "$(grep -Fc '/hegota-devnet-0/download' "$f/calls.log")" = 1 ] || fail "expected one hegota-devnet-0 fetch"
echo "ok    notes-watch: manifest includes both Hegota notes"

# 12. a slug outside the pq-/daisugi- filter is fetched, and a pin the text dropped is recorded.
fresh pins
cat > "$t/pins.toml" <<'EOF'
[[note]]
name = "orb-devnet-1"
slug = "orb-devnet-1"
pins = ["deadbeef", "keepme01"]
sha256 = "unused"
EOF
echo 'scope keepme01 only' > "$f/orb-devnet-1.txt"
NOTES_MANIFEST_TEST=$t/pins.toml run $T0
[ "$rc" = 10 ] || fail "manifest note rc=$rc"
grep -q 'orb-devnet-1/download' "$f/calls.log" || fail "manifest note not fetched"
grep -q 'hegota' "$f/calls.log" && fail "unrelated note fetched"
sed -n '/^## Pin moves/,$p' "$rec" | grep -q 'deadbeef' || fail "missing pin not recorded"
sed -n '/^## Pin moves/,$p' "$rec" | grep -q 'keepme01' && fail "present pin listed as moved"
echo "ok    notes-watch: manifest slug and pin move"

# 13. a manifest note that is not published (404) is recorded and does not stop the run.
fresh missing
echo 404 > "$f/orb-devnet-1.code"
NOTES_MANIFEST_TEST=$t/pins.toml run $T0
[ "$rc" = 10 ] || fail "404 note rc=$rc"
grep -q 'HTTP 404' "$rec" || fail "404 not recorded"
NOTES_MANIFEST_TEST=$t/pins.toml run $((T0 + 3600))
[ "$rc" = 0 ] || fail "second 404 rc=$rc $(cat "$t/err")"
echo "ok    notes-watch: unpublished note"

# 14. Report a note disappearing, changing access and returning, including changes between empty responses.
rm "$f/orb-devnet-1.code"
echo 'scope deadbeef keepme01' > "$f/orb-devnet-1.txt"
NOTES_MANIFEST_TEST=$t/pins.toml run $((T0 + 7200))
[ "$rc" = 10 ] || fail "published note rc=$rc"
prev=200
now=$((T0 + 7200))
for code in 404 403 404 200; do
  echo "$code" > "$f/orb-devnet-1.code"
  now=$((now + 3600))
  NOTES_MANIFEST_TEST=$t/pins.toml run "$now"
  [ "$rc" = 10 ] || fail "HTTP $prev -> $code rc=$rc"
  grep -F 'orb-devnet-1' "$rec" | grep -Fq "HTTP $prev -> $code" || fail "missing HTTP $prev -> $code"
  prev=$code
done
echo "ok    notes-watch: manifest note status transitions"

# 15. A dot is literal in a slug. Fetch both notes, even when the listing has only the hyphenated one.
fresh literal
cat > "$t/literal.toml" <<'TOML'
[[note]]
slug = "pq-devnet-3"
name = "listed"
[[note]]
slug = "pq.devnet-3"
name = "manifest only"
pins = ["deadbeef"]
TOML
echo 'scope: two' > "$f/pq.devnet-3.txt"
NOTES_MANIFEST_TEST=$t/literal.toml run $T0
[ "$rc" = 10 ] || fail "literal slug rc=$rc"
[ "$(grep -Fc '/pq-devnet-3/download' "$f/calls.log")" = 1 ] || fail "listed note must be fetched once"
[ "$(grep -Fc '/pq.devnet-3/download' "$f/calls.log")" = 1 ] || fail "dotted note must be fetched once"
grep -F 'pq.devnet-3' "$rec" | grep -Fq 'deadbeef' || fail "dotted note missing pin not reported"
echo "ok    notes-watch: literal manifest slugs"
