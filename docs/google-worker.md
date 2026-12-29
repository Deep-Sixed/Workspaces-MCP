# Google worker

The worker runs [gemini-cli-extensions/workspace](https://github.com/gemini-cli-extensions/workspace) at commit `089927e` with no source changes. `workers/google-workspace/shim.js` connects it to the [worker protocol](worker-transport.md). Provider data is synthetic or comes from Google, as [the workspace is configured](controller.md#google).

## Native mode

`workers/google-workspace/native.js` leaves the server's own sign-in, renewal and Google requests in place and replaces only what a guest without a network or a lasting disk cannot do:

| Replaced | With |
|---|---|
| Standard input and output | `mcp` frames |
| `tls.connect` | The same TLS, over `relay` frames |
| Reading and writing the server's two login files | Memory, plus `save` frames to the host |
| Opening a browser | A `login_url` frame, during sign-in only |
| A failed renewal | An error for that call, unless Google refused the login. The server alone would delete the login |
| Library token refresh (`oauth2.googleapis.com/token`) | Redirected to the extension's `/refreshToken` service (when `grant_type=refresh_token`), holding normal replies until the renewed token is saved |
| Feature settings | Only the services that the workspace may read |

The tests load `offline.js` first, which ends the guest if it tries to use a real network. The image build runs them without one as well.

## Managed mode

The shim and the server share one Node process. Before loading the server, the shim replaces four things:

| Replaced | With |
|---|---|
| Standard input and output | `mcp` frames |
| `https.request` | `api_proxy` frames naming an operation, such as `calendar.events.list` |
| The operating system keychain | A placeholder login. All request headers, including its token, are discarded |
| Feature settings | Read-only Calendar and Gmail |

An earlier plan used a local HTTP listener beside the server. A listener cannot tell which MCP call caused a request, and the controller requires that to refuse work for cancelled calls. Sharing the process lets Node's async context carry the call id.

The guest stays untrusted. The controller checks the lease, call, tool, policy, operation name and parameters itself, so a compromised server gains nothing by bypassing the shim.

## Supported tools

Both modes offer the same tools. Drive, Docs, Sheets and Slides are not included yet. The server's Docs tools ask for full read and write access even to read, so they would need a separate decision.

| Tool | Operations it needs |
|---|---|
| `calendar_list` | `calendar.calendarList.list` |
| `calendar_listEvents` | `calendar.events.list` |
| `calendar_getEvent` | `calendar.calendarList.list`, `calendar.events.get` |
| `calendar_findFreeTime` | `calendar.calendarList.list`, `calendar.freebusy.query` |
| `gmail_search` | `gmail.messages.list` |
| `gmail_get` | `gmail.messages.get` |
| `gmail_listLabels` | `gmail.labels.list` |

`gmail_downloadAttachment` is left out because it writes to a disk that is discarded with the worker. Nothing can send, change or delete.

The server reports provider failures as ordinary tool text containing an error, not as MCP errors. That is its own behavior and is unchanged.

## Memory

Set `worker_memory_mib = 512`. The server also works with the default 256 MiB, but the first response took about twice as long on the test host, about 10 seconds. Measure your own host with `scripts/check_google_worker.py --memory <MiB>`.

## Updating the server

1. Change the commit in the Containerfile and give the manifest a new version and file name.
2. Review the schema differences. The image build runs `shim.test.js` against the new server and fails if a manifest entry no longer matches or a tool asks for an undeclared operation.
3. Run `scripts/check_google_worker.py` on a krun host.

## Before real accounts

Google access has only been tested against a fake server. Real response shapes, sizes, rate limits and the sign-in pages are untested, and so are the connection to Google itself and the extension's real token service. A response is limited to 1 MiB by default, which a message with large inline content can exceed; that call then fails with a clear error.
