# Workspaces MCP

Workspaces MCP aims to let an assistant use several Google accounts at once, with a separate MCP endpoint and isolated worker for each account.

**Synthetic stage.** The Rust controller runs the unmodified Google Workspace MCP server in isolated workers and can sign in to Google and make its requests. This has only been tested against a fake Google with made-up accounts. Do not connect a real account until the first validation below reaches step 3.

## First use case

An assistant can read two calendars in parallel while keeping each response associated with the correct account. A request with a missing, unknown or unauthorized workspace must fail before a worker starts. Workers never receive Google credentials.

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
- Keep all Google credentials on the host. A worker names an approved operation over its pipe and the controller performs it. The [Google worker](docs/google-worker.md) runs this way without a fork.
- Use MCP over stdio inside each worker. Clients reach an endpoint through its private Unix socket or the `connect` command. Evaluate Streamable HTTP for gateway integration.

## Try the controller

Build it, then copy `workspaces.example.toml` to `workspaces.toml` and edit the paths:

```bash
cargo build --release
```

```bash
target/release/workspaces-mcp serve --config workspaces.toml
```

An MCP client that starts servers over stdio can use one entry per account:

```bash
target/release/workspaces-mcp connect alpha --config workspaces.toml
```

The configuration file is the live access policy. The controller reads it for every authorization decision, so setting `enabled = false` or removing an operation takes effect on the next check. Send `SIGHUP` to stop workers that lost access at once. If the file is missing, invalid or writable by other users, access is denied. Changing an image, adapter or limit needs a restart.

Run the tests, which need no Podman:

```bash
cargo test
```

On a host with Podman and krun, build the synthetic worker image and check real microVMs:

```bash
rustup target add x86_64-unknown-linux-musl
```

```bash
cargo build --release --example mock_worker --target x86_64-unknown-linux-musl
```

```bash
podman build -t localhost/workspaces-mcp-mock:1 -f examples/Containerfile .
```

```bash
python3 scripts/check_microvm.py --image localhost/workspaces-mcp-mock:1
```

```bash
python3 scripts/measure_idle.py --image localhost/workspaces-mcp-mock:1
```

Build the Google worker image and run it with synthetic data. The build downloads the pinned server from GitHub and its packages from npm:

```bash
podman build -t localhost/workspaces-mcp-google:0.0.8-089927e -f workers/google-workspace/Containerfile .
```

```bash
python3 scripts/check_google_worker.py
```

Add `--fake-google target/release/examples/fake_google` to also exercise both sign-in methods and TLS, after building it with `cargo build --release --examples`.

See [how the controller works](docs/controller.md) for its structure, limits and dependencies.

## First validation

1. Run two disposable workers with synthetic identities. Verify separate guest kernels, isolated scratch space, clean JSON-RPC output and teardown after cancellation. Kill the controller during an active call, restart it and verify that it removes the leftover workers.
2. Test concurrent routing, denied account switches and revocation with mock credentials. Check logs and storage for residue.
3. After both checks pass, demonstrate two independently authorized Google accounts with read-only access.

Measure time to the first successful tool response and peak memory per active workspace. Record failures and repeat the affected group before advancing.

See the [worker transport decision and synthetic acceptance criteria](docs/worker-transport.md).
