# Workspaces MCP

Workspaces MCP aims to let an assistant use several Google accounts at once, with a separate MCP endpoint and isolated worker for each account.

**Design stage.** This repository contains the initial plan. No runtime or Google integration is available yet.

## First use case

An assistant can read two calendars in parallel while keeping each response associated with the correct account. A request with a missing, unknown or unauthorized workspace must fail before a worker receives credentials.

## Lightweight Rust controller

The controller must ship as one native Rust executable. It starts workers only for authorized calls and retires them after use. Tool discovery must work without starting a microVM, including on first launch: tool schemas come from reviewed manifests shipped with the controller.

Initial engineering targets follow RunnerPool's controller budget. Measurements are pending.

| Controller metric | Target |
|---|---:|
| Stripped release executable | Under 10 MiB |
| Peak sampled idle RSS | Under 20 MiB |
| Average idle CPU | Under 0.5% of one logical core |
| Workers after idle retirement | 0 |
| Required extra controller daemons | 0 |

Measure provider runtimes and microVMs separately so the full cost of each active workspace is visible. See [engineering requirements and measurement procedure](AGENTS.md).

## Proposed design

- Bind each endpoint to one account and capability profile. Check authorization on every call, including calls made after tool discovery.
- Serve approved tool schemas without launching workers. Start a disposable Podman microVM using krun on the first authorized call and retire it after idle sessions drain.
- Keep refresh tokens outside workers. Validate that the Google adapter can use short-lived credentials before connecting live accounts.
- Use MCP over stdio inside each worker. Evaluate Streamable HTTP for gateway integration.

## First validation

1. Run two disposable workers with synthetic identities. Verify separate guest kernels, isolated scratch space, clean JSON-RPC output and teardown after cancellation. Kill the controller during an active call, restart it and verify that it removes the leftover workers.
2. Test concurrent routing, denied account switches and revocation with mock credentials. Check logs and storage for residue.
3. After both checks pass, demonstrate two independently authorized Google accounts with read-only access.

Measure time to the first successful tool response and peak memory per active workspace. Record failures and repeat the affected group before advancing.

See the [worker transport decision and synthetic acceptance criteria](docs/worker-transport.md).
