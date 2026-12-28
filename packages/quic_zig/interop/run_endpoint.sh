#!/bin/bash
# Entry point of the QUIC Interop Runner image. ROLE, TESTCASE, REQUESTS and
# SSLKEYLOGFILE come from the runner; 127 means that a test is not supported.
set -e

flags=()
case "$TESTCASE" in
  handshake | transfer | multiplexing | longrtt) ;;
  http3) if [ "$ROLE" = client ]; then flags+=(--h3); fi ;;
  chacha20) flags+=(--chacha20) ;;
  keyupdate) flags+=(--key-update) ;;
  retry) if [ "$ROLE" = server ]; then flags+=(--retry); fi ;;
  multiconnect) if [ "$ROLE" = client ]; then flags+=(--connection-per-request); fi ;;
  *) exit 127 ;;
esac

/setup.sh

if [ "$ROLE" = client ]; then
  /wait-for-it.sh sim:57832 -s -t 30
  # shellcheck disable=SC2086
  exec /quic-interop client --downloads /downloads "${flags[@]}" $CLIENT_PARAMS $REQUESTS
fi
# shellcheck disable=SC2086
exec /quic-interop server --cert /certs/cert.pem --key /certs/priv.key --www /www "${flags[@]}" $SERVER_PARAMS
