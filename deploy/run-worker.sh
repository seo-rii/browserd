#!/bin/sh
set -eu
: "${BROWSERD_RELEASE_ROOT:?immutable release root is required}"
if [ -z "${BROWSERD_KITESURF_CGROUP_ROOT:-}" ]; then
    # On systemd versions before DelegateSubgroup=, move the worker into its own
    # leaf before enabling domain controllers for its sibling engine cgroups.
    relative=$(sed -n 's/^0:://p' /proc/self/cgroup)
    case "$relative" in
        */browser-worker.service) ;;
        *) echo 'Configure BROWSERD_KITESURF_CGROUP_ROOT for a nonstandard worker service' >&2; exit 1 ;;
    esac
    BROWSERD_KITESURF_CGROUP_ROOT="/sys/fs/cgroup$relative"
    mkdir -p "$BROWSERD_KITESURF_CGROUP_ROOT/worker"
    printf '%s\n' "$$" > "$BROWSERD_KITESURF_CGROUP_ROOT/worker/cgroup.procs"
    printf '%s\n' '+cpu +memory +pids' > "$BROWSERD_KITESURF_CGROUP_ROOT/cgroup.subtree_control"
    export BROWSERD_KITESURF_CGROUP_ROOT
fi
exec "$BROWSERD_RELEASE_ROOT/bin/browser-worker"
