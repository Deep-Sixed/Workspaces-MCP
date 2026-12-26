# Worker transport decision

The local Podman/krun backend uses `--network=none` and one dedicated pair of stdin/stdout pipes per worker. The Rust controller handles provider requests in process. No host TCP proxy listener, gateway route or automatic fallback to networked workers is permitted. A dummy interface can exist without an external route. Inspect actual reachability on every supported runtime.

## Protocol requirements

- Use bounded, newline-delimited UTF-8 JSON envelopes with a channel, correlation ID and payload. Reserve `mcp` for MCP traffic and `api_proxy` for provider operations. Diagnostics belong on stderr. Reject malformed, stray, oversized or ambiguous frames and unexpected IDs.
- Bind the workspace, policy and lease generation to the controller's pipe at launch. Never select an identity from guest input. Reauthorize each operation, including after revocation. Keep Google credentials on the host. Map approved operations to fixed provider requests. Reject arbitrary URLs, redirects, headers and unapproved methods.
- Read continuously while calls are pending. Bound in-flight requests, queues and deadlines. Never wait for a provider response while holding the only reader or writer lock.
- On cancellation revoke access first, cancel pending work and ask the guest to exit over the pipe. Enforce a bounded stop with forced termination if needed. Check cleanup before releasing the slot. Reconcile uncertain writes before retrying.

## Synthetic acceptance

G3 requires concurrent workers with overlapping calls and proxy requests, successful in-policy requests, rejection of foreign, invalid and revoked leases and forbidden operations, exact stdout framing through EOF, and blocked direct external IPv4 and IPv6 access with a working host control. Exercise private routes too. A successful mock does not certify a Google adapter.

G4 requires cooperative cancellation and a stalled worker with bounded forced cleanup. Check owned containers, VM and helper PIDs, mounts, scratch and runtime paths. Record escalation separately from graceful exits.

G5 samples host VM process CPU time and RSS every 100–250 ms under concurrent synthetic load. Report the interval, workload and exclusions. Measure controller and real adapter costs separately.
