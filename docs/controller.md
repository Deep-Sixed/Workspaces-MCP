# Controller

One process runs everything on the host. It uses threads and blocking I/O, with no async runtime.

| File | Responsibility |
|---|---|
| `src/main.rs` | Commands, startup checks, signals |
| `src/config.rs` | Configuration, limits and the live access policy |
| `src/endpoint.rs` | The Unix socket, MCP requests |
| `src/accounts.rs` | The commands that add, change, remove and list accounts |
| `src/host.rs` | Free memory and processor time |
| `src/controller.rs` | Authorization, queueing, worker lifecycle |
| `src/worker.rs` | One worker's pipes, calls and provider requests |
| `src/podman.rs` | Container options, removal and leftover cleanup |
| `src/provider.rs` | The fixed table of provider operations, their addresses and synthetic data |
| `src/native.rs` | Native mode: stored logins, permissions and allowed hosts |
| `src/relay.rs` | Native mode: a worker's connections to those hosts |
| `src/outbox.rs` | Frames waiting to be written to a worker |
| `src/google.rs` | Managed mode: Google logins, access tokens and requests |
| `src/login.rs` | The `login` command for both modes |
| `src/private.rs` | Files that only their owner may read |
| `src/manifest.rs` | Reviewed tool schemas compiled into the executable |

## Access

- A client's first line, such as `{"workspace":"personal"}`, decides the workspace for the whole connection. `connect` sends it. The socket sits in a directory only the controller's user can enter, so any program running as that user can reach every enabled workspace.
- Authorization is checked when a call arrives, after its worker is ready, before and after each provider operation, and before the result is released.
- A tool is listed only if all of its operations are allowed. Provider operations that send, change or delete data do not exist in the table.
- The controller adds `io.workspaces-mcp/workspace` to each result's `_meta`, replacing any value from the guest.

## Accounts

`[accounts]` names a private directory and the kind of worker that its accounts use. Each account has a file `<name>.toml` there with `enabled`, `always_on` and `services`, and its login beside it as `<name>.json`. The commands write these files and then ask the controller to look at once, over its socket. You can also edit a file and send `SIGHUP`. `[[workspace]]` entries in the main file still work and can use other workers, but the commands do not change them.

- **Independent.** Every decision reads the main file and that one account's file. A broken account file denies access to its own account only.
- **Names.** A connection belongs to one account, not to its name. If the account is removed, or the name now stands for another account, the connection gets an error and must be opened again. Other changes apply to open connections. A changed image or adapter replaces the worker at the next call.
- **Removal.** The account's file goes first, then its worker, then its login. A worker that was just renewing the login cannot bring it back. `add` refuses a name whose old login is still there.
- **Services** stand for a set of read-only operations. A service that can change data will need its own name, so an update never gives an account more access.
- **Cost.** An account without a worker has no thread and no open file. In a test, 1,000 accounts raised the controller's memory from about 4 to 5 MB, or 6 MB after asking each one for its tools.

## Google

Each workspace states its `provider`. `synthetic` answers with made-up data. `native` and `google` (managed mode) need a `credentials` path, and two workspaces cannot share one. `[google] test_server` and `test_ca` send everything to `examples/fake_google.rs` instead. Only a loopback address is accepted.

## Native mode

- **Login.** `workspaces-mcp login <workspace> --config <file>` starts a worker for the sign-in. The extension supplies the address. The controller shows it only if it leads to Google, returns to this command, and asks for exactly the read-only permissions that the workspace's operations need. The browser's answer goes to the worker, which renews the login once to prove that renewal works. Only then is the old login replaced.
- **Storage.** The extension's two files, a key and an encrypted login, are kept in one file per workspace with mode 0600. The key is beside the login, so any program running as this user can read it. A worker gets its own workspace's files at startup and nothing is mounted. The extension derives its encryption from the worker's host name, so that is always the workspace name.
- **Renewal.** The extension renews its login by itself. The worker continues only once the controller has stored the result. If its service is briefly out of reach, the call fails and the login is kept. If Google refuses the login, the extension deletes it and the workspace needs a new sign-in.
- **Sleep.** A guest's clock runs about two seconds behind the host's, and further if the computer slept. The next call then replaces the worker, because the extension would misjudge when its login expires.
- **Policy.** A stored login must grant exactly what the policy allows. After any change to a workspace's permissions, run the login command again. Removing the login file, disabling the workspace or signing in again closes its worker at the next call or `SIGHUP`. This does not revoke the login at Google; do that in the Google account's security settings.
- **Relay.** A worker can open connections to port 443 of the API hosts for its allowed operations and of the extension's token service, and only while a call is active. TLS runs from the worker to Google, so the controller cannot read or restrict what is sent. Each worker can have 16 connections, with one unacknowledged piece of data in each direction.

On the test laptop, starting six workers in the same moment took about 17 seconds and one alone about five. The default start and call timeouts of 60 seconds allow for that.

## Managed mode

- **Login.** `workspaces-mcp login <workspace> --client <file> --config <file>` runs Google's desktop sign-in with PKCE and a one-time loopback listener. It asks only for the read-only scopes that the workspace's operations need, plus the address used to show which account signed in. The client file is the one Google Cloud offers for a desktop application.
- **Storage.** The login is a file in Google's `authorized_user` format with mode 0600. The controller refuses one that other users can access. The file is not encrypted, so any program running as this user can read it.
- **Access tokens** exist only in the controller's memory. The login file is read again for every request, so removing or replacing it applies at once.
- **Requests** use a fixed address per operation, always verify certificates against Mozilla's roots, and ignore redirects and proxy variables. Permission is checked again after a token refresh, right before sending.
- **Limits.** A response may be as large as `max_frame_bytes`. A request ends after 30 seconds or the call timeout, whichever is shorter. A rejected access token is replaced once. Other failures are passed on for the guest's client to retry.

## Worker lifecycle

A worker starts on the first authorized call, serves several calls at once, and is retired after the idle timeout. When `max_workers` is reached or memory is short, the longest-idle worker is retired to make room. A workspace with `always_on = true` gets its worker when the controller starts and keeps it. Its worker is never retired for being idle or to make room. If it stops, it is started again, after a pause that grows from one second to five minutes while it keeps failing. It stays stopped while the workspace is disabled or not signed in; after changing that by hand, send `SIGHUP` or make a call. `max_workers` must cover every such workspace, plus one if there are others. An added account beyond that stays on demand, and the command says so. Each such worker keeps its memory, about 240 MB for the Google worker, in exchange for skipping the start of about five seconds.

The number of accounts and the number of workers are separate. Two reserves in `[limits]` keep part of the computer free. They are only looked at when a worker is about to start:

- `memory_reserve_mib`, 512 by default, must remain available after giving the new worker, and every worker younger than 30 seconds, its full memory limit. A worker that grows later can still use some of the reserve.
- `cpu_reserve_percent`, off by default, is the share of processor time that must be idle before another worker starts. The first worker may always start, since a busy processor only slows it down.

A call waits for room until its timeout and then fails with a clear error.

If removal cannot be confirmed, its slot stays taken and removal is retried, on the next call or after a growing pause.

Startup takes a lock on the instance name and then removes every container labelled with that instance. Two hosts or users may reuse a name, but one Podman store must not be shared by two runtime directories with the same instance name.

After a crash, a `podman run` that was still starting could finish after the cleanup. Its input is already closed, so a healthy guest exits by itself.

## Dependencies

The executable is about 3.0 MiB, up from 0.8 MiB before Google access. Approximate shares of the earlier 616 KiB code section, from `cargo-bloat` on x86-64 Linux:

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

Native mode and the account commands added no dependencies and about 0.2 MiB.

`ureq` marks its resolver interface, which the test server setting uses, as unstable. `Cargo.lock` pins the version.

Python is used only by the development scripts.
