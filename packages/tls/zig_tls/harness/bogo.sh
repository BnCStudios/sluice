#!/usr/bin/env bash
# usage: bogo.sh <aws-lc source dir> <shim> <mode> <out dir> [--only 'GLOB;GLOB'] [--update]
# Runs the protocol test runner of AWS-LC (about a minute) and compares every
# result with bogo-<mode>.txt; see baseline.py. Exits 0 only without any
# difference, also with --only, which runs the tests with matching names.
# Modes: zig and aws-lc name the backend the shim is built with; in zig-store
# and aws-lc-store the shim checks certificates through the X509_STORE, with
# the runner's roots, instead of a callback that decides on its own.
# The other three lists build on bogo-zig.txt: after --update for zig, run
# their modes again.
# The runner compares alerts and libssl's reason codes in every mode. Where the
# Zig engine gives another reason on purpose, the list has both reasons and
# why. No mode runs the tests that bogo.json turns off, so that both backends
# have the same ones. The source is what the build fetched:
#   zig build zig-tls-harness -Dprofile=tls -Dtls-backend=zig -Doptimize=ReleaseSafe
#   bash packages/tls/zig_tls/harness/bogo.sh zig-pkg/N-V-__8AAE0N8* zig-out/bin/zig-tls-shim zig out
# Needs go and python3. WORKERS sets the number of tests at once (default 8);
# RUNNER names a compiled runner to use instead of building it.
set -euo pipefail
[ $# -ge 4 ] || { sed -n 2,18p "$0" >&2; exit 2; }
source=$(realpath "$1") shim=$(realpath "$2") mode=$3
[ -z "${RUNNER:-}" ] || RUNNER=$(realpath "$RUNNER")
mkdir -p "$4"; out=$(realpath "$4"); shift 4
here=$(cd "$(dirname "$0")" && pwd)
only="" update=()
while [ $# -gt 0 ]; do
  case $1 in
    --only) [ -n "${2:-}" ] || { echo "--only needs a pattern" >&2; exit 2; }; only=$2; shift 2 ;;
    --update) update=(--update); shift ;;
    *) echo "unknown flag $1" >&2; exit 2 ;;
  esac
done
flags=(-pipe -allow-unimplemented -shim-path "$shim" -num-workers "${WORKERS:-8}" -shim-config "$here/bogo.json")
case $mode in
  zig | zig-store | aws-lc | aws-lc-store) ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac
case $mode in *-store) flags+=(-shim-extra-flags -verify-with-store) ;; esac
[ -z "$only" ] || flags+=(-test "$only")
[ -x "$shim" ] || { echo "$shim is not a program" >&2; exit 2; }
cd "$source/ssl/test/runner"
# All files of this run stay in a directory of its own until it is judged, so
# that another run with the same out dir cannot mix with it. The runner also
# leaves its certificates there when a test fails.
TMPDIR=$(mktemp -d "$out/tmp.XXXXXX"); export TMPDIR
json=$TMPDIR/bogo-$mode.json log=$TMPDIR/bogo-$mode.log status=0
finish() {
  for file in "$json" "$log" "$TMPDIR/runner"; do
    if [ -e "$file" ]; then mv -f "$file" "$out/"; elif [ "$file" = "$json" ]; then rm -f "$out/${json##*/}"; fi
  done
  rm -rf "$TMPDIR"
}
trap finish EXIT
runner=${RUNNER:-$TMPDIR/runner}
[ -n "${RUNNER:-}" ] || go test -c -o "$runner" .
timeout -k 10 "${TIMEOUT:-1800}" "$runner" -test.v "${flags[@]}" -json-output "$json" > "$log" 2>&1 < /dev/null || status=$?
python3 -I "$here/baseline.py" bogo "$json" "$status" "$log" "$here/bogo-$mode.txt" --only "$only" "${update[@]}" && exit
echo "the runner's output is in $out/${log##*/}" >&2
exit 1
