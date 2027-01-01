# Hosting the viewer

Serve the viewer behind the authenticated browserd application at the same HTTPS
origin as its API. The gateway accepts a Bearer principal on the ticket endpoint.
Static hosting with a direct, unauthenticated upstream will return HTTP 401.

## Ticket broker contract

1. Set the HTML body's `data-api-base` to the same-origin API prefix. The default is
   `/`. Register this origin in the gateway viewer allowlist.
2. Route `POST /v1/sessions/{session_id}/viewer-ticket` through the application
   backend. Require its signed-in session, validate the request origin, and resolve
   the caller's own browserd principal. Forward the JSON body and request ID with
   that principal's authorization. Keep credentials on the server.
3. Return the upstream status, the JSON envelope and the original Secure, HttpOnly,
   SameSite=Strict viewer ticket cookie. If using a prefix, adjust only the cookie
   path to include the prefix before `/v1/sessions/{session_id}/viewer`.
   Disable caching on both paths.
4. Route the viewer WebSocket upgrade to that same gateway instance. Preserve
   Origin, the viewer cookie and the `browser-viewer.v1` subprotocol. The gateway
   consumes the one-time ticket. Reconnects need a fresh ticket.

Connect starts in read-only mode. Use Cancel while authorizing or connecting
to stop the attempt and retry with a fresh ticket. Custom `fetchTicket` callbacks
can pass the third argument's `signal` through to `fetch`.

Request control reconnects with a ticket that requests `viewer:control` and
then requests the human control lease. If the broker denies a ticket, use
Connect again to observe. If the gateway declines control, the viewer stays
connected and you can retry Request control.

Clicks and wheel events in the margins around the remote page stay local.
Dragging beyond the image clamps the pointer to the nearest page edge.
If the browser cancels the drag or loses capture, the viewer releases control
so the worker can reset the pressed button.

Run `npm test` in this directory. The application test exercises a simulated
same-origin broker and WebSocket, including initial refusal, a read-only reconnect,
a control session, input after decoding and disconnect. To validate a deployment,
repeat these steps with a read-only user and a control-enabled user. Confirm the
viewer socket upgrades only with a fresh ticket and that credentials stay out of
URLs, response bodies and JavaScript storage.
