# Private read transport

The engine host uses the private `Policy` entrypoint in `policy-service.mjs` as its
`BROWSERD_POLICY` service binding. The policy service needs a fixed
`BROWSERD_EGRESS` binding to the browserd egress daemon's private loopback
control listener. The daemon accepts up to 128 grants by default. Set
`BROWSER_EGRESS_KITESURF_MAX_GRANTS` to a value between 1 and 1024 to adjust capacity.
The externally reachable engine must expose neither private service.
The production host uses `browserd-session-read-v1`. The fixture host uses
`browserd-fixture-read-v1`. Tickets are bound to the issuing profile.

| Caller | Operation | Authentication and result |
| --- | --- | --- |
| Worker | `POST /v1/kitesurf/sessions` | Worker bearer and admitted egress fence, tenant, policy digest, lease, instance and generation. Allocates the native public-web route and returns a single-use ticket. |
| Worker | `POST /v1/kitesurf/sessions/renew`, `/v1/kitesurf/sessions/end` | Same worker bearer, exact egress fence, instance and generation. Renewal takes a lease TTL in milliseconds. Termination cancels open requests. |
| Fixture worker | `POST /v1/kitesurf/issue` | Existing worker bearer, exact active install receipt and tenant, session connection generation, approved origin and TTL. Returns a single-use ticket. |
| Host admission | `POST /v1/kitesurf/claim` | Ticket bearer, engine revision and profile. Returns a private network capability, separate provider lease and instance IDs, decimal generation, and expiry. |
| Fixture read guard | `POST /v1/kitesurf/read-active` | Private network capability, exact instance and generation. Checks the current route and safety observation before a local typed read. |
| Session egress | `POST /v1/kitesurf/forward` | Network capability bearer, generation, deadline and one HTTP hop. Session grants support GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS with bodies up to 1 MiB. Origin-pinned fixture grants support GET and HEAD. |
| Host session end | `POST /v1/kitesurf/end` | Network capability bearer, generation and engine connection ID. Revokes the capability and its in-flight reads. |

For the origin-pinned fixture a trusted worker supplies `tenant_id`, `active`, stable `lease_id`, `instance_id`, `connection_generation`
(nonzero u64), `approved_origin` and `ttl_millis` (1–300000). It must use its
admitted session assignment and policy decision. Only the resource lease ID is appropriate for a CDP observation. Its separate network bearer must stay inside the host. The original attachment
limits the grant lifetime. Losing an issue or claim reply consumes the attempt.
The worker can separately revoke the underlying route using its existing
control API. Its durable session lease and physical reclamation accounting
are independent of this network capability.

Redirect responses go back to the engine, so each hop needs its own check.
The session route uses the native public-web policy on every hop. A fixture grant also restricts requests to its approved origin. The native route handles DNS and actual
peer authorization, byte and connection quotas, TLS verification and route
revocation. The service forwards origin headers inside the envelope and
keeps broker credentials on the private call. The reply contains the bounded
origin bytes and headers, including separate Set-Cookie values.

Run the service-binding contract and the Linux native broker qualification with the source lockfile's workerd binary. The latter installs a real egress descriptor, serves an HTTP origin inside a disconnected network namespace, checks its receipt count and revokes the grant.

```sh
workerd test services/kitesurf-host/policy-test.capnp
scripts/kitesurf/qualify-policy-service.sh /path/to/pinned/workerd
```

Configuring a real private network path, qualifying the deployed engine and
providing durable session ownership are separate promotion gates. This
package does not provision or enable a production backend.

## Qualify the typed read against a TLS origin

On Linux with user namespaces, iproute2, OpenSSL and Python 3, pass a prepared
source-pinned Kitesurf checkout, the version of this host containing the pinned
document reader (PR #35), and the browserd checkout containing the
`kitesurf_native_read_fixture` worker integration test. After those prerequisites
land, the last two arguments can point to this checkout's host and root.

```sh
scripts/kitesurf/qualify-native-engine.sh /path/to/prepared/kitesurf \
    /path/to/browserd/services/kitesurf-host /path/to/browserd
```

The command bundles the host locally and compiles the two Rust test binaries.
A disconnected network namespace owns its DNS fixtures, TLS origin and ephemeral
CA. The asserted path starts at the typed worker approval, crosses the real
engine and its private Policy binding, and uses an egress descriptor installed
by SCM_RIGHTS. The origin must receive the page and its stylesheet redirect.
The worker must read the fresh document marker and the redirected destination
must receive zero TCP connections. Tickets and keys stay in the private temporary
directory. This gate covers the pinned local fixture and has no production
routing or deployment step.
