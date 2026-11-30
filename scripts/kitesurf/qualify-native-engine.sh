#!/usr/bin/env bash
# Run a typed worker read all the way through the actual wrapped engine and native policy.
set -euo pipefail
umask 077
if [[ $# != 3 ]]; then
    echo "usage: $0 PREPARED_KITESURF_CHECKOUT PINNED_HOST_DIRECTORY TYPED_READER_CHECKOUT" >&2
    exit 2
fi
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
upstream=$(cd "$1" && pwd -P)
host=$(cd "$2" && pwd -P)
reader=$(cd "$3" && pwd -P)
test -f "$host/read-fixture.mjs"
test -f "$reader/bins/browser-worker/tests/kitesurf_native_read_fixture.rs"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bundle"
export WRANGLER_SEND_METRICS=false
node "$host/fixture.mjs" "$upstream" bundle "$work/bundle"

test_executable() {
    local root=$1 scope=$2 package=$3 selector=$4 target=$5
    (cd "$root"
     # Path packages from different browserd worktrees must have independent Cargo caches.
     export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}/$scope"
     if [[ -v CARGO_BUILD_BUILD_DIR ]]; then export CARGO_BUILD_BUILD_DIR="$CARGO_BUILD_BUILD_DIR/$scope"; fi
     cargo test --locked -p "$package" "$selector" "$target" --no-run --message-format=json) | python3 -c '
import json, sys
bins = [r["executable"] for r in map(json.loads, sys.stdin) if r.get("executable")
        and r["target"]["name"] == sys.argv[1] and r["profile"]["test"]]
if len(bins) != 1:
    sys.exit("Expected one named qualification executable")
print(bins[0])
' "$target"
}
native_test=$(test_executable "$repo" egressd browser-egressd --bin browser-egressd)
reader_test=$(test_executable "$reader" worker browser-worker --test kitesurf_native_read_fixture)
export BROWSERD_ENGINE_CHAIN_DIR="$work" BROWSERD_ENGINE_CHAIN_UPSTREAM="$upstream"
export BROWSERD_ENGINE_CHAIN_POLICY="$repo/services/kitesurf-host/policy-service.mjs"
export BROWSERD_ENGINE_CHAIN_SCRIPT="$repo/scripts/kitesurf/native-engine.mjs"
export BROWSERD_ENGINE_CHAIN_READER="$reader_test"
unset MINIFLARE_WORKERD_PATH WORKERD_BINARY_PATH HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
export NO_PROXY='*'
timeout --kill-after=5 65 unshare --user --map-root-user --net --pid --fork --kill-child \
    --mount --propagation private bash -eu -o pipefail -s -- "$repo" "$native_test" <<'ISOLATED'
cd "$BROWSERD_ENGINE_CHAIN_DIR"
test "$(ip -o link show | wc -l)" -eq 1
ip link set lo up
ip addr add 93.184.216.34/32 dev lo
ip addr add 93.184.216.35/32 dev lo
printf '%s\n' '127.0.0.1 localhost' '::1 localhost' \
    '93.184.216.34 fixture.browserd.test' '93.184.216.35 denied.browserd.test' > hosts
mount --bind "$PWD/hosts" /etc/hosts
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=fixture-ca \
    -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.pem 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN=fixture.browserd.test \
    -keyout host.key -out host.csr 2>/dev/null
openssl x509 -req -days 1 -in host.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -extfile <(echo 'subjectAltName=DNS:fixture.browserd.test') -out host.pem 2>/dev/null
python3 -B "$1/scripts/kitesurf/native-engine-origin.py" &
origin=$!
trap 'kill "$origin" 2>/dev/null || true; wait "$origin" 2>/dev/null || true' EXIT
for ((i=0; i<100; i++)); do [[ ! -e origin-ready ]] || break; sleep .03; done
test -f origin-ready
SSL_CERT_FILE="$PWD/ca.pem" "$2" --exact --ignored \
    kitesurf_broker::tests::pinned_engine_and_typed_worker_read_through_the_installed_route
python3 - <<'PY'
import json
from pathlib import Path
rows = [json.loads(line) for line in Path("requests").read_text().splitlines()]
if sorted(rows) != [
    ["/redirect.css", "fixture.browserd.test", False],
    ["/worker-read", "fixture.browserd.test", False],
]:
    raise SystemExit("unexpected fixed-origin request count, host, path, or credential")
if {json.loads(line) for line in Path("sni").read_text().splitlines()} != {"fixture.browserd.test"}:
    raise SystemExit("unexpected TLS server name")
if Path("denied").exists():
    raise SystemExit("off-origin destination accepted a TCP connection")
print("Typed worker read passed; trusted TLS origin received the document and redirect, denied origin accepted 0 connections.")
PY
ISOLATED
