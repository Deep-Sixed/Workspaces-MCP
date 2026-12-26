# Workspaces MCP

Workspaces MCP aims to let an assistant use several Google accounts at once, with a separate MCP endpoint and isolated worker for each account.

**Design stage.** This repository contains the initial plan. No runtime or Google integration is available yet.

## First use case

An assistant can read two calendars in parallel while keeping each response associated with the correct account. A request with a missing, unknown or unauthorized workspace must fail before a worker receives credentials.

## Proposed design

- Bind each endpoint to one account and capability profile. Check authorization on every call, including calls made after tool discovery.
- Serve approved tool schemas without launching workers. Start a disposable Podman microVM using krun on the first authorized call and retire it after idle sessions drain.
- Keep refresh tokens outside workers. Validate that the Google adapter can use short-lived credentials before connecting live accounts.
- Use MCP over stdio inside each worker. Evaluate Streamable HTTP for gateway integration.

## First validation

1. Run two disposable workers with synthetic identities. Verify separate guest kernels, isolated scratch space, clean JSON-RPC output and teardown after cancellation.
2. Test concurrent routing, denied account switches and revocation with mock credentials. Check logs and storage for residue.
3. After both checks pass, demonstrate two independently authorized Google accounts with read-only access.

Measure time to the first successful tool response and peak memory per active workspace. Record failures and repeat the affected group before advancing.
