# Workspaces MCP

Workspaces MCP aims to let an assistant use any number of Google accounts at once, with a separate MCP connection, isolated worker, services and permissions for each account.

**Synthetic stage.** Each account gets its own microVM running the unmodified Google Workspace extension, with its own login. A small Rust controller starts these workers on demand. This has only been tested against a fake Google with made-up accounts. Do not connect a real account until the first validation below reaches step 3.

## First use case

An assistant can read two calendars in parallel while keeping each response associated with the correct account. A request with a missing, unknown or unauthorized workspace must fail before a worker starts. One worker can never use another account's login.

## Two modes

Both use the same worker image, and each workspace chooses its own mode.

| | Native mode (recommended) | Managed mode (advanced) |
|---|---|---|
| Setup per account | One `login` command | A Google Cloud project with your own OAuth client, then one `login` command |
| Who talks to Google | The extension, through an encrypted relay | The controller, one approved operation at a time |
| Where the login is used | Inside that account's own microVM | Only on the host |
| What limits a compromised worker | Google's permissions for that login, and a list of allowed hosts | Every operation is checked by the controller |

In native mode, **the permissions granted at sign-in are the real limit**. The relay decides which hosts a worker may reach but cannot see what is sent to them. A compromised worker could use, or leak through Google's own services, the login of its own account. The controller therefore asks only for read-only permissions and refuses a login that grants anything else. Use managed mode where that is not enough.

Native mode signs in through the extension's own Google application and its token service. Check that its terms allow your use before connecting a real account.

## Lightweight Rust controller

The controller must ship as one native Rust executable. It starts workers only for authorized calls and retires them after use, unless a workspace is set to `always_on`. Tool discovery must work without starting a microVM, including on first launch: tool schemas come from reviewed manifests shipped with the controller.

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
- Give workers no network. In native mode the controller relays a worker's encrypted connections to the few hosts it needs. In managed mode a worker names an approved operation and the controller performs it. The [Google worker](docs/google-worker.md) runs both ways without a fork.
- Use MCP over stdio inside each worker. Clients reach a workspace through the `connect` command or the controller's private Unix socket. Evaluate Streamable HTTP for gateway integration.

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

Set `always_on = true` on a workspace to keep its worker running and skip the start of a few seconds. The [example configuration](workspaces.example.toml) shows the limits.

The configuration file is the live access policy. The controller reads it for every authorization decision, so setting `enabled = false` or removing an operation takes effect on the next check. Send `SIGHUP` to stop workers that lost access at once. If the file is missing, invalid or writable by other users, access is denied. Changing a limit, or the `[podman]` or `[google]` section, needs a restart.

### Add accounts

With an `[accounts]` section in the configuration, accounts come and go while the controller runs. There is no limit on their number, and adding one needs no other change. Choose the services that each account should offer, then sign in. The second command prints an address to open in a browser on the same computer:

```bash
target/release/workspaces-mcp add personal --services gmail,calendar --config workspaces.toml
```

```bash
target/release/workspaces-mcp login personal --config workspaces.toml
```

Services only allow reading. `gmail` and `calendar` are supported so far. The other commands:

```bash
target/release/workspaces-mcp list --config workspaces.toml
```

```bash
target/release/workspaces-mcp set personal --services calendar --always-on yes --config workspaces.toml
```

```bash
target/release/workspaces-mcp remove personal --config workspaces.toml
```

Changing the services means signing in again, because each login only covers what its account offers. `remove` also deletes the login from this computer. Changes apply at once and leave other accounts and their workers alone.

During the synthetic stage the controller refuses native mode unless `[google] test_server` is set, so this cannot reach Google yet.

Run the tests, which need no Podman:

```bash
cargo test
```

On a host with Podman and krun, build the synthetic worker image and check real microVMs. This needs a C compiler for musl, which Debian and Ubuntu ship as `musl-tools`:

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

Add `--fake-google target/release/examples/fake_google` to also exercise sign-in and TLS, after building it with `cargo build --release --examples`.

Check native mode with two made-up accounts, then with six:

```bash
python3 scripts/check_native.py --accounts 2
```

```bash
python3 scripts/check_native.py --accounts 6
```

Repeat the idle measurement with relayed connections and saved logins:

```bash
python3 scripts/measure_idle.py --native --image localhost/workspaces-mcp-mock:1
```

See [how the controller works](docs/controller.md) for its structure, limits and dependencies.

## First validation

1. Run two disposable workers with synthetic identities. Verify separate guest kernels, isolated scratch space, clean JSON-RPC output and teardown after cancellation. Kill the controller during an active call, restart it and verify that it removes the leftover workers.
2. Test concurrent routing, denied account switches and revocation with mock credentials. Check logs and storage for residue.
3. After both checks pass, demonstrate two independently authorized Google accounts with read-only access.

Measure time to the first successful tool response and peak memory per active workspace. Record failures and repeat the affected group before advancing.

See the [worker transport decision and synthetic acceptance criteria](docs/worker-transport.md).
