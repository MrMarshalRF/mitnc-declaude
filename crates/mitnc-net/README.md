# mitnc-net

`MitncHttpLayer::new(guard)` is a Tower layer for `http::Request<B>` services
returning `http::Response<R>` where `R: From<String>`. Set the request extension
`PeerAddr(actual_tcp_peer.ip())` in trusted server integration code. Never derive
this extension from a client header. Core owns any configured trusted-proxy walk.
The middleware forwards the original body without reading or buffering it and
polls readiness on the same inner service instance it calls.

Missing peer metadata returns **503**. More than 256 headers or 65536 total
header name/value bytes returns **431**, before copying header values. These are
integration/input errors, separate from model policy. A denied policy returns
**403**, `X-MITNC-Policy: denied` and JSON containing safe rule IDs. Audit policy
forwards marked clients. The response does not include evidence or request data.
The hosting server remains responsible for connection/framing/body limits and
inserting the observed peer; no server or listener is installed by this crate.

`check_mcp_frame(&guard, bytes)` preserves core's parse-error versus policy-decision
result. For a denied decision, `mcp_refusal(&decision, Some(&validated_id))`
constructs JSON-RPC error **-32003**. Notifications without IDs get no response.
The caller owns framing, transport closure and retaining a denied initialize
verdict across subsequent session frames; this adapter is stateless. Self-declared
client metadata does not authenticate a model or prove authorship.

## Optional explicit CIDR synchronization

```console
cargo run -p mitnc-net --features sync --bin mitnc-sync -- --help
cargo run -p mitnc-net --features sync --bin mitnc-sync -- --output cidrs.json --snapshot-date YYYY-MM-DD
```

The second command makes explicit outbound HTTPS requests. Supply the retrieval
date; it is provenance, not proof that the source's contents are current. Defaults
are the official outbound IP documentation and crawler JSON. `--source
outbound|bots|sail` may be repeated to choose feeds. SAIL is opt-in: its availability
and current schema have not been verified, so an unavailable or unsupported feed
fails without replacing the previous cache. No network requests occur during
ordinary guard construction or adapter use.

Sources are exact HTTPS allowlisted endpoints; redirects and environment proxies
are disabled. Each response and the final cache are capped at 1 MiB. Each selected
feed must succeed. Only the outbound documentation section is parsed; inbound API
destination ranges are excluded. JSON feeds require `prefixes` records containing
`ipv4Prefix` or `ipv6Prefix`. A changed/unknown structure is rejected. Nonempty
prefixes require IPv4 `/16` or narrower, IPv6 `/32` or narrower, and zero host bits.
The cache uses the shared core schema and validation, including the 4096-prefix
limit, then persists a flushed temporary file from the destination's directory
over the old cache atomically. A fetch, validation or write failure retains the
existing cache. No partial-source fallback or automatic updater is installed.

The cache format is `{schema_version:1,snapshot_date,updated_unix,cidrs,sources}`.
Configure core's optional `[network].cache_path` to read it, with default maximum
age 168 hours. The core performs an offline bounded read and adds accepted ranges
to its embedded snapshot. Source lists are provenance, never instructions to fetch.

Windows unit/integration tests cover same-instance readiness, allow/deny/audit,
missing/spoofed peer headers, bounded header copying, MCP response semantics,
feed validation, excluding inbound destinations, and replacing an existing file
while preserving old data on validation/persist failure. The built updater also
retrieved the official outbound documentation and crawler feed successfully on
Windows; the captured outbound body was checked separately by the parser.
Axum/Actix server integration, Linux/macOS execution and SAIL schema parity have
not been exercised. No integrity challenge is installed; the optional
model-independent canary described in the broader specification remains unimplemented.
