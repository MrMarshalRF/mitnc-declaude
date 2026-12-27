# mitnc-local

`inspect_local()` returns local policy signals. `check_local(&Guard)` honors
`detectors.env_vars` and `detectors.process_ancestry` and applies the guard policy.
It performs no network requests, telemetry, writes, or persistent caching.

API configuration names are checked through OS presence-only APIs; API key
values are never read or copied. Nonsecret `CLAUDECODE` and
`CLAUDE_CODE_CHILD_SESSION` require exact `1`; other known session markers
require nonempty presence. Markers are self-declared policy evidence and can
be spoofed. `ANTHROPIC_API_KEY` or
`ANTHROPIC_BASE_URL` contributes only one Soft signal (20).

Ancestry uses sysinfo 0.37.2 with only its `system` feature and per-PID refreshes
of parent, owner, start time, name and executable path. It examines at most 64
ancestors, stopping at cycles, missing ownership, a different user, unreadable
metadata or an obvious reused PID. Names are exact case-insensitive executable
matches; a Claude.app component must precede Contents/MacOS. Evidence contains
no PID, username, private path, process arguments or environment value.

Windows/Linux ancestry is implemented; actual cross-platform verification must
be reported separately. macOS performs environment checks only: the selected
dependency's macOS process refresh fetches a combined argument/environment block
even when those fields are disabled, which conflicts with the no-key-value-read
contract. macOS ancestry and other unsupported OS ancestry return no signals.
Denied reads, containers, process
exit/reparenting, same-second PID reuse, renamed executable paths and permission
boundaries can hide ancestors. A clean result means no supported signal was
observed and is not a proof that no agent exists. OS/library metadata calls have
no hard wall-clock deadline; the traversal count is bounded.

The original spec's arbitrary `CLAUDE_CODE_*` prefix enumeration, interpreter
package detection in command arguments, session mtime correlation, sockets,
shell snapshots, file-descriptor inspection and noninteractive PATH/file
heuristics are **not implemented**. Command arguments and process environments
can contain secrets; they are deliberately not collected. Transcripts are never
read. This crate makes no measured coverage, evasion resistance or timing claim.
