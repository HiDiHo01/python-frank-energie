# Smart Battery linking

These authenticated operations are opt-in. The existing battery catalogue and
linked-device inventory never invoke them automatically.

| Method | Purpose |
| --- | --- |
| `smart_battery_start_connecting_battery(provider)` | Initiate a provider linking flow, possibly creating server-side state; returns login and redirect URLs. |
| `smart_battery_get_connect_requests()` | List pending connection records independently of linked batteries. |
| `smart_battery_get_connect_request_devices(session_id)` | Read candidate devices for the supplied session, without selecting or linking them. |

Use a provider value from the advertised catalogue, not a guessed enum. Start
only after the user deliberately chooses to connect a battery. The client sends
one initiation POST; it never opens or follows the returned URLs or HTTP
redirects, never completes the connection, and never replays an uncertain
initiation. A token may be renewed *before* a request, using the existing
client policy, but an authentication failure after submission is not retried.
A null response, timeout, cancellation, authentication failure, malformed
response or HTTP error is not proof that no session was created. Reconcile
through the pending-request read rather than automatically retrying.

```python
from python_frank_energie import FrankEnergie, SmartBatteryConnectionUrls


async def start_linking(client: FrankEnergie, selected_provider: str) -> SmartBatteryConnectionUrls | None:
    """Call only after an explicit user action; return URLs privately to the caller."""
    return await client.smart_battery_start_connecting_battery(selected_provider)
```

The `SmartBatteryConnectionUrls` result exposes `login_url` and `redirect_url`.
The SDK deliberately requires absolute HTTPS URLs with a hostname and a valid
port when present. It rejects embedded credentials, whitespace, control
characters, backslashes and malformed percent escapes; these checks are not a
complete URI validation or a trust decision. This is a conservative SDK policy, not a verified list
of provider schemes or trusted hosts. If a provider uses another callback
scheme, verify that contract before extending the policy. Before opening any
returned URL, the caller must independently verify its destination against the
intended provider; HTTPS alone does not establish trust.

`SmartBatteryConnectRequest` exposes `id`, `brand`, `error` and `status`;
`SmartBatteryConnectRequestDevice` exposes `device_id`, `title` and `subtitle`.
These are raw provider text where present, including unknown statuses. An
explicit null root returns `None`; an explicit empty list returns `[]` for the
read methods. Missing selected keys, malformed values or GraphQL errors raise
rather than silently returning empty data. None of these models represent
confirmed linked or controllable batteries. Never log, serialize into public
diagnostics or persist the returned credential-bearing URLs or attributes.

## Evidence and limits

Direct offline inspection of Frank Energie Android 4.38.0 (build 318), on
2026-12-31, recovered the exact named documents: `SmartBatteryStartConnectingBattery`
with `$provider: String!`, `SmartBatteryGetConnectRequests` with no arguments, and
`SmartBatteryGetConnectRequestDevices` with `$sessionId: String!`. The candidate
response does not echo the session or site reference, and the pending request
selection does not expose a `sessionId`. Do not assume a request ID is a session
ID: obtain a verified session identifier through the actual provider flow. The
SDK binds the supplied ID unchanged but cannot independently attest provider-side
ownership, session expiry, response identity or cross-account isolation.

Field types, nullability, provider URLs, server-side effects and account coverage
are not established by static documents. Strict nonblank identifier and nullable
text validation, authentication and HTTPS validation are SDK-side choices, tested
with synthetic data. No live linking, provider requests or introspection were
performed. See [SDK architecture](ARCHITECTURE.md) and [authentication](authentication.md).
