#!/usr/bin/env bash
# usage: bogo.sh <aws-lc source dir> <shim> <zig|aws-lc> <out dir> [runner flags...]
# Runs the protocol test runner of AWS-LC (about a minute) and prints a
# summary with every failure. The Zig engine gets -loose-errors, since the
# runner compares libssl's reason codes; alerts are still checked.
set -euo pipefail
[ $# -ge 4 ] || { sed -n 2,5p "$0" >&2; exit 2; }
source=$(realpath "$1") shim=$(realpath "$2") backend=$3
mkdir -p "$4"; out=$(realpath "$4"); shift 4
here=$(cd "$(dirname "$0")" && pwd)
flags=(-pipe -allow-unimplemented -shim-path "$shim" -num-workers "${WORKERS:-8}")
case $backend in
  zig) flags+=(-loose-errors -shim-config "$here/bogo.json") ;;
  aws-lc) ;;
  *) echo "unknown backend $backend" >&2; exit 2 ;;
esac
cd "$source/ssl/test/runner"
[ -x "$out/runner" ] || go test -c -o "$out/runner" .
rm -f "$out/bogo-$backend.json"
# The runner also exits non-zero for a failed test; the summary decides.
"$out/runner" -test.v "${flags[@]}" -json-output "$out/bogo-$backend.json" "$@" \
  > "$out/bogo-$backend.log" 2>&1 < /dev/null || true
python3 -I - "$out/bogo-$backend.json" <<'PY'
import collections, json, sys
with open(sys.argv[1]) as f:
    tests = json.load(f)["tests"]
count = collections.Counter(t["actual"] for t in tests.values())
print(f"{len(tests)} ran: {count['PASS']} pass, {count['FAIL']} fail, {count['SKIP']} need flags the shim lacks")
failed = sorted(name for name, t in tests.items() if t["actual"] not in ("PASS", "SKIP"))
print("\n".join(failed))
sys.exit(bool(failed) or not tests)
PY
