#!/usr/bin/env bash
# Run the pinned workerd Policy service against the native broker and a real
# HTTP origin. Only the private test network has this origin on its loopback.
set -euo pipefail
umask 077
test "$#" -eq 1 || { echo "Usage: $0 /path/to/lockfile-pinned-workerd" >&2; exit 2; }
exec 8<"$1"
cd "$(dirname "$0")/../.."
test_binary=$(cargo test --locked -p browser-egressd --bin browser-egressd --no-run --message-format=json | python3 -c '
import json, sys
tests = [item["executable"] for item in map(json.loads, sys.stdin)
         if item.get("target", {}).get("name") == "browser-egressd"
         and item.get("profile", {}).get("test") and item.get("executable")]
if len(tests) != 1:
    sys.exit("Expected one browser-egressd test binary")
print(tests[0])
')
exec 9<"$test_binary"
unshare --user --map-root-user --net bash -ceu '
  ip link set lo up
  ip addr add 93.184.216.34/32 dev lo
  export BROWSERD_KITESURF_WORKERD=/proc/self/fd/8
  /proc/self/fd/9 --exact --ignored kitesurf_broker::tests::workerd_policy_binding_forwards_only_the_live_approved_read
'
