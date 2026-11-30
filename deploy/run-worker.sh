#!/bin/sh
set -eu
: "${BROWSERD_RELEASE_ROOT:?immutable release root is required}"
export BROWSERD_KITESURF_WORKERD="${BROWSERD_KITESURF_WORKERD:-$BROWSERD_RELEASE_ROOT/kitesurf/workerd}"
export BROWSERD_KITESURF_CONFIG="${BROWSERD_KITESURF_CONFIG:-$BROWSERD_RELEASE_ROOT/kitesurf/host/runtime.capnp}"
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
# Type=notify keeps dependents waiting for the worker RPC socket to accept connections.
# The probe and notifier are spawned only after the worker enters its leaf, so
# the unit's delegation root stays free of processes while enabling controllers.
if [ -n "${NOTIFY_SOCKET:-}" ]; then
    (
        /usr/bin/python3 "$BROWSERD_RELEASE_ROOT/deploy/wait_ready.py" worker &&
            exec /usr/bin/systemd-notify --ready
    ) &
fi
exec "$BROWSERD_RELEASE_ROOT/bin/browser-worker"
