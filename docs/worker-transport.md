# Worker transport decision

The local Podman/krun backend uses `--network=none` and one dedicated pair of stdin/stdout pipes per worker. The Rust controller handles provider requests in process. No host TCP proxy listener, gateway route or automatic fallback to networked workers is permitted. A dummy interface can exist without an external route. Inspect actual reachability on every supported runtime.

## Protocol requirements

- Use bounded, newline-delimited UTF-8 JSON envelopes with a channel, correlation ID and payload. Reserve `mcp` for MCP traffic, `api_proxy` for provider operations, `relay` for a native worker's connections and `control` for startup, logins and shutdown. Diagnostics belong on stderr. Reject malformed, stray, oversized or ambiguous frames and unexpected IDs.
- Bind the workspace, policy and lease generation to the controller's pipe at launch. Never select an identity from guest input. Reauthorize each operation, including after revocation. In managed mode, keep Google credentials on the host. Map approved operations to fixed provider requests. Reject arbitrary URLs, redirects, headers and unapproved methods.
- Read continuously while calls are pending. Bound in-flight requests, queues and deadlines. Never wait for a provider response while holding the only reader or writer lock.
- On cancellation revoke access first, cancel pending work and ask the guest to exit over the pipe. Enforce a bounded stop with forced termination if needed. Check cleanup before releasing the slot. Reconcile uncertain writes before retrying.

## Frames

Every line is `{"channel": ..., "id": <integer>, "payload": {...}}`. Unknown or repeated envelope fields are errors. The guest must exit when its input ends.

| Channel | Direction | Payload |
|---|---|---|
| `control`, id 0 | to guest | `{"type": "init", "protocol": 1, "lease": "...", "max_frame": <bytes>}` first, `{"type": "shutdown"}` last |
| `control`, id 0 | to controller | `{"ready": 1}`, once |
| `mcp` | to guest | A JSON-RPC `tools/call` request whose id equals the envelope id, or `notifications/cancelled` |
| `mcp` | to controller | One JSON-RPC response for each request, including cancelled ones |
| `api_proxy` | to controller | `{"call": <mcp id>, "lease": "...", "operation": "...", "params": {...}}` |
| `api_proxy` | to guest | `{"status": 200, "body": {...}}` with the request's id |

Native mode adds these. From any other worker they are errors.

| Channel | Direction | Payload |
|---|---|---|
| `control`, id 0 | to guest | `init` also has `native`: `scopes`, `files`, the sign-in `port` and a `test_ca` |
| `control`, id 0 | to controller, then to guest | `{"login_url": "..."}`, answered by `{"type": "callback", "query": "..."}` |
| `control` | to controller, then to guest | `{"save": {"name": "key" or "token", "data": <base64 or null>}}`, answered by `{"type": "saved"}` |
| `relay` | to controller | `{"open": {"host": "...", "port": 443}}`, `{"data": <base64>}`, `{"close": {}}` |
| `relay` | to guest | `{"data": <base64>}`, `{"written": {}}`, `{"end": {}}`, `{"closed": "<reason>"}` |

Relay ids name connections and must increase. The guest sends the next piece of a connection only after `written`. A host that is not allowed gets `closed`, and the worker keeps running.

The pipe decides the workspace. The lease is a second check. `call` names the MCP call that needs the data, so a cancelled call loses access at once and an operation outside that tool's manifest entry is refused.

A bad frame closes the worker and fails its calls. A refused operation returns 403 and leaves it running. A cancelled call keeps its slot until the guest answers. If the guest does not answer within the grace period, the worker is removed, which also fails any other calls it was serving.

## Synthetic acceptance

G3 requires concurrent workers with overlapping calls and proxy requests, successful in-policy requests, rejection of foreign, invalid and revoked leases and forbidden operations, exact stdout framing through EOF, and blocked direct external IPv4 and IPv6 access with a working host control. Exercise private routes too. A successful mock does not certify a Google adapter; see [the Google worker](google-worker.md).

G4 requires cooperative cancellation and a stalled worker with bounded forced cleanup. Check owned containers, VM and helper PIDs, mounts, scratch and runtime paths. Record escalation separately from graceful exits.

G5 samples host VM process CPU time and RSS every 100–250 ms under concurrent synthetic load. Report the interval, workload and exclusions. Measure controller and real adapter costs separately.
