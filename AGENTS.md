# Workspaces MCP engineering requirements

## Rust and resource use

Build the controller in stable Rust and ship one native executable. Keep routing, policy enforcement, credential brokering and worker lifecycle management in that process. Provider adapters may need their own runtimes inside isolated workers. Keep those runtimes out of the host controller.

- Prefer the standard library for simple tasks. Use maintained libraries for protocols, TLS and cryptography. Document the need and size impact of new runtime dependencies.
- Use local configuration and minimal persistent state. Avoid mandatory external databases, queues, helper daemons and management interfaces.
- Serve authorized discovery from bounded metadata caches without starting workers. Fill the caches from reviewed schema manifests shipped with the controller and tied to an adapter version. On a cache miss, reload the manifest. If it is missing or does not match the configured adapter version, return an error instead of starting a worker or serving stale schemas. Recheck authorization for every invocation. Never cache credentials in tool metadata.
- Start workers on demand, except for workspaces configured as always on. Bound concurrency, memory, queue length, message size and timeouts. Drain active calls before idle retirement. Avoid busy polling.
- Label every worker as owned by this controller instance. At startup, find and remove workers left by an earlier run of that instance before accepting calls.
- Keep real credentials and account data outside Git. Preserve isolation and authorization when optimizing.

## Validation

Follow the README validation order. Repeat any failed or partial group before advancing. Use synthetic identities until isolation and mock authorization checks pass.

Measure the stripped release executable in bytes. With two synthetic workspaces configured and no workers running, allow 30 seconds to settle, then sample controller RSS once per second for 180 seconds. Report peak sampled RSS and CPU time divided by elapsed wall time as a percentage of one logical core. Take this sample twice: from a cold start, and again in the same controller process after at least 100 cycles of worker start, call and retirement. Report both results and apply the budget to each. Verify discovery starts zero workers and idle retirement returns the worker count to zero.

Record the commit, toolchain, platform and build settings. Report active worker memory, startup latency and cleanup separately. Keep host-specific evidence private: store it in `/evidence/`, which Git ignores. Investigate budget overruns before declaring the lightweight targets met.
