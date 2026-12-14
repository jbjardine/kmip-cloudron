#!/bin/sh
# A fresh, loopback-only, in-memory OpenBao for the synthetic integration suite.
set -eu
set +x
command -v bao >/dev/null
command -v openssl >/dev/null
command -v curl >/dev/null
addr=127.0.0.1:18749
export KMIP_BAO_DEV_URL="http://$addr"
export KMIP_BAO_DEV_MOUNT=secret
KMIP_BAO_DEV_TOKEN=$(openssl rand -hex 32)
export KMIP_BAO_DEV_TOKEN
# The dev server prints its token on startup. Never forward that output.
BAO_DEV_ROOT_TOKEN_ID="$KMIP_BAO_DEV_TOKEN" bao server -dev -dev-no-store-token -dev-listen-address="$addr" >/dev/null 2>&1 &
server=$!
cleanup() {
  kill "$server" 2>/dev/null || true
  wait "$server" || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM
attempt=0
while kill -0 "$server" 2>/dev/null; do
  if curl --noproxy '*' --max-time 1 -fs "$KMIP_BAO_DEV_URL/v1/sys/health" >/dev/null; then
    kill -0 "$server"
    go test -count=1 -timeout=60s -v ./integration -run 'WithOpenBaoDev$'
    exit 0
  fi
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 60 ]; then break; fi
  sleep 0.2
done
echo 'Local OpenBao dev server did not start. Check bao and port 18749.' >&2
exit 1
