# Release delivery

Version 0.1.0 is delivered as native and source archives through GitHub Releases.
Access to this private repository's releases requires repository permission.
There is no crates.io publication
and no release-signature claim. `SHA256SUMS` and `SHA256SUMS.json` detect changed
bytes; they do not authenticate a publisher.

Native archives contain `mitnc-exec`, `mitnc-sync`, the shared and static C ABI
libraries (plus the Windows MSVC import library), `include/mitnc.h`, examples,
example configuration, license, notices and documentation. Each native producer
uses its actual `rustc -vV` host triple in the filename and manifest. Linux GNU
archives require a compatible glibc runtime; inspect the producer manifest and
runner evidence before choosing a target. Windows archives are x86-64 MSVC.
macOS asset architecture follows the actual runner, not a generic macOS label.
macOS local detection currently checks environment markers only; it does not
inspect process ancestry. Forensics and canary features are not implemented.

Every archive includes deterministic `SHA256.json` with exact payload paths,
sizes, modes and SHA-256 hashes. The manifest excludes itself; the outer release
checksums cover the complete archive. The packager reads every archived member
back and compares exact membership, bytes and modes. The source archive is made
from regular Git-tracked blobs at the exact accepted clean checkout revision.
Local work, target trees, project configuration, credentials and Git metadata are
excluded. `third-party/DEPENDENCIES.json` records the locked registry packages,
declared license expressions, source URLs and included license/notice document
hashes. For two objc2 framework crates, the registry package omits license text;
the producer selects their explicitly offered Zlib option and includes its full
canonical SPDX terms, pinned to the SPDX source revision and SHA-256. This
selection applies only to `objc2-core-foundation` and `objc2-io-kit` version
`0.3.2`, and refuses a package expression that does not offer standalone Zlib.
The exact upstream licensing overview, links and Apple SDK caveat remain
alongside the full terms. Attribution records the upstream repository/revision
and actual package authors metadata; missing authors are marked as not provided,
without inventing copyright holders or years. This records the selected license
documents and does not certify Apple SDK rights or legal compliance.
It selects the locked resolved graph filtered for the producer target, including
workspace dev/build dependencies, and is an inventory, not legal
certification. Third-party licenses continue to apply to their respective code.

The release workflow accepts only `v0.1.0` and its exact 40-character accepted
commit, verifies the repository remains private, and builds native archives
before release promotion. Publication jobs do not run on pull
requests or arbitrary branch refs. A failed or uncertain publication must be
reconciled against its existing run, release and exact asset identity before a rerun.

Before tagging, review the exact source diff and payload inventory, pass the
scoped checks and commit accepted files. Wait for that main commit's CI to pass.
To prepare the release, push the exact
accepted tag or dispatch the release workflow on that tag with the matching
`revision` input. The workflow uploads a draft release and reads its complete
assets back before final promotion, after native packaging and complete
checksum verification.
Never retry an unknown publish by deleting/recreating a tag or release. Keep
previously accepted archives available for rollback; consumers select a prior
archive explicitly, with no automatic installation.
