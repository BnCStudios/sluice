#!/usr/bin/env bash
# usage: anvil.sh server|client <zig-tls-peer> <cert.pem> <key.pem> <out dir> [--update]
# Runs TLS-Anvil 1.7.1 against zig-tls-peer in a container without a network,
# where the two talk over the container's own loopback. PODMAN may hold a
# podman command with its own storage. Compares every result with
# anvil-<role>.txt, see baseline.py, and exits 0 only without a difference.
# The lists are for strength 1, which takes 10 to 30 minutes, and an RSA
# certificate: tests/serverX509Cert.pem and serverX509Key.pem of tlsfuzzer.
# X25519MLKEM768 stays out, since 1.7.1 cannot store such a key share of a
# client and stops.
set -euo pipefail
[ $# -ge 5 ] || { sed -n 2,10p "$0" >&2; exit 2; }
role=$1 peer=$(realpath "$2") cert=$(realpath "$3") key=$(realpath "$4")
mkdir -p "$5"; out=$(realpath "$5"); shift 5
here=$(cd "$(dirname "$0")" && pwd)
case "$*" in "" | --update) ;; *) echo "unknown flags $*" >&2; exit 2 ;; esac
image=ghcr.io/tls-attacker/tlsanvil@sha256:7137ab5b38cde07c697b9950a55bb1361e367b67cb328a11f7581d6f9272042a
groups=X25519:P-256:P-384
# To a test that expects a refusal, a crash can look like one. So "ended" gets
# the status of a server that is gone before it is stopped here, and of each
# client that a signal ended.
case $role in
  server) run="/w/peer server -port 4433 -cert /w/cert -key /w/key -groups $groups > /output/peer.log 2>&1 & peer=\$!; sleep 1
java -jar /apps/TLS-Anvil.jar \"\$@\" server -connect localhost:4433; status=\$?
sleep 0.2; if kill -0 \$peer; then kill \$peer; else wait \$peer; echo \$? > /output/ended; fi
exit \$status" ;;
  client) run="printf '#!/bin/sh\n/w/peer client -port 4433 -groups $groups >> /output/peer.log 2>&1\nstatus=\$?\n[ \$status -lt 128 ] || echo \$status >> /output/ended\nexit \$status\n' > /tmp/connect; chmod +x /tmp/connect
exec java -jar /apps/TLS-Anvil.jar \"\$@\" client -port 4433 -triggerScript /tmp/connect" ;;
  *) echo "server or client" >&2; exit 2 ;;
esac
# All files of this run stay in a directory of its own until it is judged, so
# that another run with the same out dir cannot mix with it. One at a time then
# puts them in their place.
own=$(mktemp -d "$out/run.XXXXXX")
finish() {
  exec 9< "$out"; flock 9
  rm -rf "$out/results" "$out/peer.log" "$out/ended"
  for file in "$own"/*; do rm -rf "$out/${file##*/}"; mv "$file" "$out/"; done
  rm -rf "$own"
}
trap finish EXIT
status=0
${PODMAN:-podman} run --rm --network=none --memory "${MEMORY:-4g}" --cpus "${CPUS:-4}" \
  -v "$peer:/w/peer:ro" -v "$cert:/w/cert:ro" -v "$key:/w/key:ro" -v "$own:/output" \
  --entrypoint bash "$image" -c "$run" anvil \
  -disableTcpDump -strength 1 -parallelHandshakes 4 -parallelTests 4 -outputFolder /output/results \
  > "$own/anvil.log" 2>&1 || status=$?
if [ -e "$own/ended" ]; then
  echo "the peer ended with status $(sort -u "$own/ended" | xargs), see $out/peer.log" >&2
  exit 1
fi
if grep -aE 'panic: |^(Segmentation fault|Illegal instruction|Bus error|Arithmetic exception|General protection)' "$own/peer.log" >&2; then
  echo "the peer crashed, see $out/peer.log" >&2
  exit 1
fi
[ -s "$own/peer.log" ] || { echo "the peer left no log" >&2; exit 1; }
python3 -I "$here/baseline.py" anvil "$own/results" "$status" "$here/anvil-$role.txt" "$@"
