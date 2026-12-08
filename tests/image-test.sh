#!/usr/bin/env bash
# Image test: a real Uptime Kuma 2, the helper beside it, a probe app elsewhere, and a stand-in for
# the Flux API. Passes when both probes registered themselves, Kuma shows their monitors UP, the
# monitor with a password was not handed out, and another owner's app is refused.
#
#   bash tests/image-test.sh <image>
set -euo pipefail
IMG="${1:?image}"
KUMA_IMG="${KUMA_IMG:-louislam/uptime-kuma:2}"
HERE="$(cd "$(dirname "$0")" && pwd)"
NET=kp-ci
# The Kuma container carries the name FluxOS gives it (flux<Component>_<app>), so the helper
# reaches it exactly as on a node.
KUMA=fluxuptimekuma_kuma

cleanup() {
  docker rm -f "$KUMA" kp-helper kp-probe kp-flux ci-target >/dev/null 2>&1 || true
  docker volume rm kp-kuma >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
fail() { echo "FAIL: $*"; for c in kp-helper kp-probe; do echo "--- $c"; docker logs "$c" 2>&1 | tail -20; done; exit 1; }
trap cleanup EXIT
cleanup

docker network create --subnet 172.30.0.0/24 "$NET" >/dev/null
docker volume create kp-kuma >/dev/null
docker run -d --name ci-target --network "$NET" nginx:alpine >/dev/null
docker create --name kp-flux --network "$NET" --ip 172.30.0.5 node:24-alpine node /m.cjs >/dev/null
docker cp "$HERE/mock-flux.cjs" kp-flux:/m.cjs
docker start kp-flux >/dev/null
docker run -d --name "$KUMA" --network "$NET" --ip 172.30.0.11 -v kp-kuma:/app/data -e UPTIME_KUMA_DB_TYPE=sqlite "$KUMA_IMG" >/dev/null

echo "waiting for Uptime Kuma"
for i in $(seq 1 60); do
  docker exec "$KUMA" node -e "fetch('http://127.0.0.1:3001/api/entry-page').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))" 2>/dev/null && break
  [ "$i" = 60 ] && fail "Uptime Kuma did not start"; sleep 3
done
docker cp "$HERE/kuma-seed.cjs" "$KUMA:/tmp/seed.cjs"
docker cp "$HERE/kuma-state.cjs" "$KUMA:/tmp/state.cjs"
docker exec "$KUMA" node /tmp/seed.cjs || fail "seeding Kuma"

COMMON=(-e KUMA_APP=kuma -e FLUX_API=http://172.30.0.5:9000 -e KUMA_PUSH_BASE=http://172.30.0.11:3001)
docker run -d --name kp-helper --network "$NET" --ip 172.30.0.10 -v kp-kuma:/kuma "${COMMON[@]}" \
  -e ROLE=helper -e KUMA_INTERNAL="http://$KUMA:3001" "$IMG" >/dev/null
docker run -d --name kp-probe --network "$NET" --ip 172.30.0.20 "${COMMON[@]}" -e ROLE=probe -e PROBE_APP=probes "$IMG" >/dev/null

[ "$(docker exec kp-helper id -un)" = node ] || fail "the image does not run as node"

echo "waiting for both probes to report UP"
for i in $(seq 1 40); do
  state="$(docker exec "$KUMA" node /tmp/state.cjs)"
  up=$(echo "$state" | jq '[.[] | select(.type == "push" and .status == 1)] | length')
  [ "$up" -ge 2 ] && break
  [ "$i" = 40 ] && { echo "$state" | jq .; fail "probes did not report UP"; }
  sleep 3
done
echo "$state" | jq -c '.[]'
groups=$(echo "$state" | jq '[.[] | select(.type == "group")] | length')
pushes=$(echo "$state" | jq '[.[] | select(.type == "push")] | length')
[ "$groups" = 2 ] || fail "expected 2 probe groups, got $groups"
[ "$pushes" = 2 ] || fail "expected 2 probe monitors (the one with a password excluded), got $pushes"
echo "$state" | jq -e 'all(.[]; (.name | test("Admin")) | not)' >/dev/null || fail "the monitor with a password reached a probe"

code=$(docker run --rm --network "$NET" --ip 172.30.0.30 curlimages/curl -s -o /dev/null -w '%{http_code}' \
  -X POST -H 'content-type: application/json' -d '{"app":"theirs","pub":"x"}' http://172.30.0.10:8080/register)
[ "$code" = 403 ] || fail "another owner's app got $code, not 403"

# Registering again (the probes do every ten minutes) adds nothing.
docker restart kp-probe >/dev/null; sleep 15
again=$(docker exec "$KUMA" node /tmp/state.cjs | jq 'length')
[ "$again" = 4 ] || fail "re-registration changed the monitor count to $again"

echo "PASS"
