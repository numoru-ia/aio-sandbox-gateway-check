#!/usr/bin/env bash
# End-to-end demo on fictitious configs. Fixtures are stored as *.example so nobody (and no agent)
# mistakes them for real deployments. Nothing is fetched from the network.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=./bin/aio-sandbox-gateway-check
[ -x "$BIN" ] || go build -o bin/ ./cmd/...
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
F=examples/fixtures

expect() { # expect <exit> <file> <rule>...
  local want=$1 f=$2; shift 2
  set +e; "$BIN" -ci "$f" | tee "$T/out.txt"; local code=${PIPESTATUS[0]}; set -e
  [ "$code" -eq "$want" ] || { echo "expected exit $want, got $code"; exit 1; }
  for r in "$@"; do grep -q " $r " "$T/out.txt" || { echo "missing $r"; exit 1; }; done
  echo
}

echo "== compose: ghcr latest (= 1.11.0 on 2026-12-19) published on all interfaces"
expect 2 "$F/compose-exposed.yml.example" aio-1x-vulnerable gateway-published
echo "== shell script: old 1.x tag, port 9000 on all interfaces, no key"
expect 2 "$F/run-old.sh.example" aio-1x-vulnerable gateway-published no-api-key
echo "== compose: 2.x image, loopback only, key set"
expect 0 "$F/compose-private.yml.example" aio-2x
echo "== nginx: map on \$request_uri with an extension exemption (CVE-2026-147579 pattern)"
expect 2 "$F/gateway-vulnerable.conf.example" request-uri-extension-exemption
echo "== nginx: same map on \$uri"
"$BIN" -ci "$F/gateway-fixed.conf.example" | grep -q '^ok'
echo "ok"
echo
echo "demo OK"
