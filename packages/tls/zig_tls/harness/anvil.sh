#!/usr/bin/env bash
# usage: anvil.sh server|client <zig-tls-peer> <cert.pem> <key.pem> <out dir> [TLS-Anvil flags...]
# Runs TLS-Anvil 1.7.1 against zig-tls-peer in a container without a network,
# where the two talk over the container's own loopback. PODMAN may hold a
# podman command with its own storage. Takes from 10 minutes to hours;
# X25519MLKEM768 stays out, since 1.7.1 cannot store such a key share of a
# client and stops. "-strength 1" (the default here) is the short form.
set -euo pipefail
[ $# -ge 5 ] || { sed -n 2,6p "$0" >&2; exit 2; }
role=$1 peer=$(realpath "$2") cert=$(realpath "$3") key=$(realpath "$4")
mkdir -p "$5"; out=$(realpath "$5"); shift 5
image=ghcr.io/tls-attacker/tlsanvil@sha256:7137ab5b38cde07c697b9950a55bb1361e367b67cb328a11f7581d6f9272042a
groups=X25519:P-256:P-384
case $role in
  server) run="/w/peer server -port 4433 -cert /w/cert -key /w/key -groups $groups > /output/peer.log 2>&1 & sleep 1
exec java -jar /apps/TLS-Anvil.jar \"\$@\" server -connect localhost:4433" ;;
  client) run="printf '#!/bin/sh\nexec /w/peer client -port 4433 -groups $groups >> /output/peer.log 2>&1\n' > /tmp/connect; chmod +x /tmp/connect
exec java -jar /apps/TLS-Anvil.jar \"\$@\" client -port 4433 -triggerScript /tmp/connect" ;;
  *) echo "server or client" >&2; exit 2 ;;
esac
${PODMAN:-podman} run --rm --network=none --memory "${MEMORY:-4g}" --cpus "${CPUS:-4}" \
  -v "$peer:/w/peer:ro" -v "$cert:/w/cert:ro" -v "$key:/w/key:ro" -v "$out:/output" \
  --entrypoint bash "$image" -c "$run" anvil \
  -disableTcpDump -strength 1 -parallelHandshakes 4 -parallelTests 4 -outputFolder /output/results "$@" \
  > "$out/anvil.log" 2>&1
python3 -I - "$out/results/report.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    report = json.load(f)
print({k: v for k, v in report.items() if isinstance(v, (int, str))})
PY
