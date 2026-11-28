#!/usr/bin/env bash
# Build from a local upstream clone, including only objects at the pinned revision.
set -euo pipefail
if [[ $# -ne 1 ]]; then
  echo "usage: $0 KITESURF_GIT_CHECKOUT" >&2
  exit 2
fi
checkout=$(realpath -- "$1")
cd -- "$(dirname -- "$0")"
pin=$(python3 -c 'import json; print(json.load(open("runtime.json"))["commit"])')
dockerfile=$(python3 -c 'import json; print(json.load(open("runtime.json"))["dockerfile"])')
devtools=$(python3 -c 'import json; print(json.load(open("runtime.json"))["build_args"]["DEVTOOLS"])')
git -C "$checkout" archive --format=tar "$pin" |
  docker build --file "$dockerfile" --build-arg "DEVTOOLS=$devtools" \
    --build-arg "VERSION=$pin" --label "org.opencontainers.image.revision=$pin" \
    --tag "browserd-kitesurf:$pin" -
