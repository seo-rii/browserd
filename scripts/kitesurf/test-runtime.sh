#!/usr/bin/env bash
# Run from any directory against a locally built Linux session bundle.
set -euo pipefail
if [[ $# != 1 ]]; then
  echo "Usage: bash scripts/kitesurf/test-runtime.sh <bundle-directory>" >&2
  exit 2
fi
runtime=$(cd "$1" && pwd -P)
export BROWSERD_KITESURF_RUNTIME="$runtime"
cd "$(dirname "$0")/../.."
host=services/kitesurf-host
(
  cd "$host"
  "$runtime/workerd" test --no-verbose test.capnp
)
node --test "$host/test/live-session.mjs"
if [[ -n ${BROWSERD_TEST_CHROMIUM:-} ]]; then
  node --test "$host/test/live-parity.mjs"
fi

# Build before opening the host. A mistyped Cargo filter succeeds with zero
# tests, so check the exact test name before spending the one-use ticket.
session=session::live_session_actions_and_read_recovery
client=(cargo test --locked -p browserd-backend-kitesurf --test observation "$session" -- --ignored --exact)
"${client[@]}" --list | grep -Fx "$session: test"
node "$host/test/live-runtime.mjs" "${client[@]}"
