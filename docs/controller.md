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
| `src/provider.rs` | The fixed table of provider operations, their addresses and synthetic data |
| `src/google.rs` | Google logins, access tokens and requests |
| `src/login.rs` | The `login` command |
| `src/extension.rs` | The Gemini extension's sign-in address |
| `src/manifest.rs` | Reviewed tool schemas compiled into the executable |

## Access

- The socket a client opens decides the workspace. Sockets sit in a directory only the controller's user can enter, so any program running as that user can reach every enabled workspace.
- Authorization is checked when a call arrives, after its worker is ready, before and after each provider operation, and before the result is released.
- A tool is listed only if all of its operations are allowed. Provider operations that send, change or delete data do not exist in the table.
- The controller adds `io.workspaces-mcp/workspace` to each result's `_meta`, replacing any value from the guest.

## Google

Each workspace states its `provider`. `synthetic` answers with made-up data. `google` needs a `credentials` path, and two workspaces cannot share one.

- **Login.** `workspaces-mcp login <workspace> --client <file> --config <file>` runs Google's desktop sign-in with PKCE and a one-time loopback listener. It asks only for the read-only scopes that the workspace's operations need, plus the address used to show which account signed in. The client file is the one Google Cloud offers for a desktop application.
- **Storage.** The login is a file in Google's `authorized_user` format with mode 0600. The controller refuses one that other users can access. The file is not encrypted, so any program running as this user can read it.
- **Access tokens** exist only in the controller's memory. The login file is read again for every request, so removing or replacing it applies at once.
- **Requests** use a fixed address per operation, always verify certificates against Mozilla's roots, and ignore redirects and proxy variables. Permission is checked again after a token refresh, right before sending.
- **Limits.** A response may be as large as `max_frame_bytes`. A request ends after 30 seconds or the call timeout, whichever is shorter. A rejected access token is replaced once. Other failures are passed on for the guest's client to retry.

### Signing in with the Gemini extension's client

`login = "gemini-extension"` in a workspace uses the OAuth client that the [Gemini Workspace extension](https://github.com/gemini-cli-extensions/workspace) publishes, so nobody has to set up a Google Cloud project. The default, `own-client`, is the flow described above and is unchanged.

**This only works with `test_server`, and the controller refuses it otherwise.** [Google's API terms](https://developers.google.com/terms) say that a client id identifies its developer's own application and that an application may not mask its identity. The extension's repository neither offers its client to other applications nor rules that out. Get its owners' agreement before removing the check in `src/config.rs`.

1. `workspaces-mcp login <workspace> --config <file>` starts a one-time guest without a network from the workspace's image. The unmodified upstream code builds the sign-in address there, and the guest is removed.
2. The controller accepts only the exact address it expects: Google's sign-in page, the extension's service as the redirect target, this workspace's read-only scopes and no others, and this command's own loopback port.
3. After sign-in, the extension's service redirects the browser to that port with the tokens. The controller checks the `state` value, refuses any scope beyond those requested, looks up which account signed in, and stores the login with mode 0600. No guest receives a token.

It is weaker than `own-client` in these ways, which are part of the upstream design:

- The extension's service sees the refresh token at sign-in and at every refresh, about once an hour while in use. Its owners can change it or turn it off.
- There is no PKCE, and the tokens appear in a loopback address, which the browser may keep in its history.
- Google's page names the extension, not this project. It may pick an account without asking, so check the address that the command prints.
- If the user declines, the service does not redirect back, and the command waits for its five-minute limit.

A login file of one kind is refused by a workspace configured for the other.

`[google] test_server` and `test_ca` send all of this to `examples/fake_google.rs` instead. Only a loopback address is accepted.

## Worker lifecycle

A worker starts on the first authorized call, serves several calls at once, and is retired after the idle timeout. When `max_workers` is reached, the longest-idle worker is retired to make room. If removal cannot be confirmed, its slot stays taken and removal is retried on the next call.

Startup takes a lock on the instance name and then removes every container labelled with that instance. Two hosts or users may reuse a name, but one Podman store must not be shared by two runtime directories with the same instance name.

After a crash, a `podman run` that was still starting could finish after the cleanup. Its input is already closed, so a healthy guest exits by itself.

## Dependencies

The executable is about 2.9 MiB, up from 0.8 MiB before Google access. Approximate shares of the earlier 616 KiB code section, from `cargo-bloat` on x86-64 Linux:

| Crate | Need | Code |
|---|---|---:|
| `serde`, `serde_json` | Strict JSON for MCP and worker frames | 81 KiB |
| `toml` | Configuration parsing | 87 KiB |
| `signal-hook` | Clean shutdown and policy reload, which the standard library cannot do | 5 KiB |

Google access added about 2.0 MiB together:

| Crate | Need |
|---|---|
| `ureq`, with `rustls` and Mozilla's root certificates | HTTPS without an async runtime |
| `aws-lc-rs` | Cryptography for `rustls`, and SHA-256 for PKCE. The smaller `ring` is deprecated by `rustls` |
| `base64` | OAuth encodings. `ureq` already includes it |

`ureq` marks its resolver interface, which the test server setting uses, as unstable. `Cargo.lock` pins the version.

Python is used only by the development scripts.
