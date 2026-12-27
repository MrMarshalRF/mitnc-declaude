# MITNC-DeClaude

Shields for science.

MITNC-DeClaude is an offline-first Rust library and executable wrapper for maintainers who choose to refuse clients carrying Claude/Anthropic policy signals. It provides explicit decisions and reason IDs for local programs, HTTP services and MCP integrations.

**License:** MIT-derived **source-available**, with a full **No Claude** restriction. Everyone else receives the permissions described in [LICENSE](LICENSE). This is not the standard MIT License or OSI-approved open source. Technical policy configuration does not waive the license restriction.

This initial implementation has been exercised on Windows. Linux and macOS CI is configured, but those jobs have not been run for this revision. It implements a bounded subset of the broader design; see [coverage and limits](#coverage-and-limits).

## Build and check

The tested toolchain is Rust 1.99.1 for Windows MSVC. The manifests declare Rust 1.88 as a minimum constraint; that older toolchain has not been verified here.

```console
cargo build --workspace --all-features --locked
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo fmt --all -- --check
```

Ordinary library use makes no network requests. The optional `mitnc-sync` binary is the only included network client. No background updater, telemetry service, server, system installation or deployment is performed.

## Existing programs

```console
cargo run -p mitnc-exec -- --check --json
cargo run -p mitnc-exec -- --config mitnc.example.toml -- python my_program.py
cargo run -p mitnc-exec -- --mode audit --check --json
```

Use `--` before the target program. Arguments are passed separately, without constructing a shell command. A refused invocation exits **77** before starting the target. Invalid command/configuration input exits **64**; a missing executable exits **127**, and other launch errors exit **126**. Allowed Unix invocations replace the wrapper with `exec`; Windows waits for the child and returns its status. Windows process and signal behavior differs from Unix `exec`.

`--check` never launches a target. JSON goes to stdout in check mode and stderr when launching a target, preserving the target's stdout. Audit mode permits execution while reporting signals. Allowed programs retain their normal operating-system permissions: this wrapper is not a sandbox, a backup system or a rollback mechanism.

## Rust

Add the unpublished library from a local checkout:

```toml
[dependencies]
mitnc = { path = "../mitnc-declaude" }
```

```rust
fn main() {
    mitnc::guard_or_exit();
    // Application work starts only after the local policy check.
}
```

For a decision without exiting:

```rust
let decision = mitnc::Guard::default().check_local();
if !decision.allowed {
    // Handle refusal explicitly.
}
```

`mitnc-core` exposes the scoring engine, configuration, IPv4/IPv6 radix matcher and raw HTTP/MCP checks. `mitnc-local` supplies local signals. The facade combines them. See the source and crate READMEs for exact interfaces; no crate has been published to crates.io.

## HTTP and MCP

[`mitnc-net`](crates/mitnc-net/README.md) provides a Tower layer and pure JSON-RPC helpers. The trusted server integration must insert `PeerAddr(actual_tcp_peer.ip())` from the accepted connection. A missing peer returns **503**; excessive headers return **431**. A policy refusal returns **403**, `X-MITNC-Policy: denied`, and safe rule IDs. Request bodies pass through untouched by the Tower layer.

Forwarded client addresses are used only when the observed TCP peer matches an explicitly configured trusted proxy. Select exactly one forwarding-header format and ensure that proxy overwrites or appends that format correctly. The default trusts no proxy. Client-supplied forwarding headers never establish transport identity.

MCP parsing errors remain separate from a denied policy decision. `check_mcp_frame` checks a frame; `mcp_refusal` builds error **-32003** for a denied request with a valid request ID. The host owns framing, session state and transport closure. Retain a denied initialization verdict across later session frames, which may omit client metadata. The crate does not install an MCP server or close a transport itself.

## C ABI and other languages

```console
cargo build -p mitnc-ffi --locked
python examples/ffi_check.py target/debug/mitnc_ffi.dll
```

The FFI target is named `mitnc_ffi` to avoid colliding with the Rust facade's `mitnc` artifacts. Platform outputs include `mitnc_ffi.dll`, `libmitnc_ffi.so` and `libmitnc_ffi.dylib`; only the Windows DLL was exercised here. The reviewed [C header](crates/mitnc-ffi/include/mitnc.h) and [C example](examples/ffi_check.c) use stable function names:

- `mitnc_check_local`: local decision, **0** allow, **77** deny, **-1** error.
- `mitnc_check_request`: explicit peer, headers and optional bounded payload.
- `mitnc_last_decision_json`: borrowed thread-local result until the next check on that thread or thread exit; do not free it.

Mode values are **0** enforce, **1** audit and **2** strict. Other values are errors. The C caller must supply valid readable pointers and correctly sized allocations; arbitrary non-null pointers cannot be validated safely. Strings must terminate within 8193 bytes, at most 128 headers are accepted, and payloads are limited to 1 MiB. This ABI uses default configuration and trusts no proxy. The header is maintained manually, not generated by cbindgen.

## Configuration

Start with [mitnc.example.toml](mitnc.example.toml). Load it explicitly with the CLI or `Config::from_toml`; no configuration file is discovered automatically.

- **Enforce:** positive Hard rules deny immediately, even above the configured score threshold. Other denial requires a threshold and meaningful non-Soft evidence.
- **Audit:** always allows while reporting signals.
- **Strict:** lowers the threshold to at most 60. Soft signals alone still cannot deny.

Rule IDs are deduplicated and scores saturate rather than overflow. Merely storing `ANTHROPIC_API_KEY` or `ANTHROPIC_BASE_URL` contributes one Soft signal and does not deny ordinary developers. API key values are not read. Nonsecret boolean session markers require exactly `1`; other supported session markers require a nonempty value.

Unknown configuration keys and unsupported enabled probes are errors. A nonempty emergency bypass-token setting is unsupported. `fail_closed` controls inspection/configuration-cache failures; it does not turn malformed MCP input into a model identification. An IP allowlist exempts CIDR matching only, not explicit client markers or fail-closed diagnostics.

## Optional IP updates

```console
cargo run -p mitnc-net --features sync --bin mitnc-sync -- --output cidrs.json --snapshot-date 2026-12-27
```

Supply the actual retrieval date. This command explicitly fetches the official [outbound IP documentation](https://platform.claude.com/docs/en/api/ip-addresses) and [crawler feed](https://claude.com/crawling/bots.json). Only outbound request-source ranges are extracted; inbound API destination addresses and phased-out outbound addresses are excluded. SAIL is an optional `--source sail` feed; availability and schema parity are unverified.

Every selected feed must succeed and pass bounds/schema/prefix validation before atomic cache replacement. A failure preserves the previous destination. Redirects and environment proxy discovery are disabled. Both responses and the cache are capped at 1 MiB. Prefixes require IPv4 `/16` or narrower, IPv6 `/32` or narrower, zero host bits and a maximum of 4096 entries.

Set `[network].cache_path` to use the result. Relative paths resolve from the process working directory. A guard loads the optional cache once, offline, at construction; its default maximum age is 168 hours. No automatic reload or network update occurs. A rejected cache leaves the embedded snapshot active, with a safe diagnostic, unless `fail_closed = true` requests refusal.

## Coverage and limits

| Component | Initial implementation |
| --- | --- |
| Local environment | Known session markers; API configuration-name presence, never API key values |
| Process ancestry | Bounded same-user executable-name/path checks on Windows/Linux; Windows exercised |
| macOS local checks | Environment only; ancestry deliberately disabled because the selected dependency reads process arguments/environment internally |
| HTTP | Self-declared UA/vendor markers, official request-source CIDRs and explicit trusted-proxy handling |
| MCP | Initialization/client metadata and bounded raw-frame checking; caller retains session enforcement |
| Payload signals | Named metadata hints; ordinary quoted text remains Soft evidence |
| Optional cache | Validated offline read, explicit updater and atomic replacement |
| Not implemented | Arbitrary unknown `CLAUDE_CODE_*` enumeration, interpreter command-argument detection, live-session mtime correlation, socket/FD/shell-snapshot probes, behavioral timing telemetry, integrity canary, Proxy-Wasm and dedicated Axum/Actix adapters |

These are policy signals, not authenticated model identity. Headers and environment markers can be removed or forged; shared addresses do not identify an individual customer. Permission boundaries, process exit, renamed executables, detached sessions and private proxies can hide activity. Human copy-and-paste cannot be detected. No coverage percentage, model-authorship proof, evasion immunity or data-integrity guarantee is claimed.

The guards do not automatically open research files or session transcripts, and local environment checks do not read API key values. Raw HTTP/MCP APIs can inspect bounded payload bytes explicitly supplied by their caller; built-in decision evidence omits those contents. The module does not delete or edit a user's data and cannot undo changes made by another tool. Keep independent backups, permissions and data-integrity checks for valuable research material. See [SECURITY.md](SECURITY.md).

