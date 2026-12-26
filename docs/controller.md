# Controller

One process runs everything on the host. It uses threads and blocking I/O, with no async runtime.

| File | Responsibility |
|---|---|
| `src/main.rs` | Commands, startup checks, signals |
| `src/config.rs` | Configuration, limits and the live access policy |
| `src/endpoint.rs` | One Unix socket per workspace, MCP requests |
| `src/controller.rs` | Authorization, queueing, worker lifecycle |
| `src/worker.rs` | One worker's pipes, calls and provider requests |
| `src/podman.rs` | Container options, removal and leftover cleanup |
| `src/provider.rs` | The fixed table of provider operations, synthetic data only |
| `src/manifest.rs` | Reviewed tool schemas compiled into the executable |

## Access

- The socket a client opens decides the workspace. Sockets sit in a directory only the controller's user can enter, so any program running as that user can reach every enabled workspace.
- Authorization is checked when a call arrives, after its worker is ready, before and after each provider operation, and before the result is released.
- A tool is listed only if all of its operations are allowed. Provider operations that send, change or delete data do not exist in the table.
- The controller adds `io.workspaces-mcp/workspace` to each result's `_meta`, replacing any value from the guest.

## Worker lifecycle

A worker starts on the first authorized call, serves several calls at once, and is retired after the idle timeout. When `max_workers` is reached, the longest-idle worker is retired to make room. If removal cannot be confirmed, its slot stays taken and removal is retried on the next call.

Startup takes a lock on the instance name and then removes every container labelled with that instance. Two hosts or users may reuse a name, but one Podman store must not be shared by two runtime directories with the same instance name.

After a crash, a `podman run` that was still starting could finish after the cleanup. Its input is already closed, so a healthy guest exits by itself.

## Dependencies

Approximate shares of the 616 KiB code section, from `cargo-bloat` on x86-64 Linux:

| Crate | Need | Code |
|---|---|---:|
| `serde`, `serde_json` | Strict JSON for MCP and worker frames | 81 KiB |
| `toml` | Configuration parsing | 87 KiB |
| `signal-hook` | Clean shutdown and policy reload, which the standard library cannot do | 5 KiB |

Python is used only by the development scripts.
