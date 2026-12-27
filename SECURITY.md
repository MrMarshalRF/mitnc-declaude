# Security boundaries

MITNC-DeClaude applies a maintainer-selected access policy. It does not authenticate model identity, authorize access to a user's files, isolate an allowed program or replace server authentication. Source availability lets a local operator inspect and alter the guard; the No Claude license is a separate restriction.

Local inspection stays within supported same-user process metadata and known environment names. It does not collect process command arguments, foreign process environments, transcripts or API key values. macOS ancestry is disabled because the selected sysinfo implementation can read arguments and environment even when their refresh flags are disabled. Inspection failures can hide a signal; choose `fail_closed` only after evaluating the effect on legitimate callers.

HTTP integrations must provide the actual peer address from trusted transport code. Proxy trust and the selected forwarding-header format are explicit configuration. Public CIDRs and self-declared metadata are signals, not credentials. The hosting server owns authentication, connection/body limits and session enforcement. The C ABI requires valid caller-owned memory.

Optional synchronization makes explicit HTTPS requests to fixed official sources, bounds input and validates a complete candidate before replacing the cache. It is not a signed-feed protocol and cannot guarantee that an upstream publisher or host remains uncompromised. No secret bypass token, custom cryptographic protection or background updater is installed.

Report a reproducible defect with the affected revision, platform, sanitized input and expected/observed behavior. Do not submit API keys, credentials, transcripts or private research data in issues. Do not probe systems that you do not control to demonstrate a report.

