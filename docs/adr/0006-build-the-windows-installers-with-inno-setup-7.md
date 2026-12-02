# ADR-0006: Build the Windows installers with Inno Setup 7

Status: Accepted
Date: 2026-12-01

## Context

The project ships its Windows installers, built from `packaging/windows/TheWatcher.iss`,
so the compiler that builds them is part of what ships. Until now the documentation
said "Install Inno Setup 6" (since 2026-05-01) and the release workflow looked for
`Inno Setup 6\ISCC.exe` and fell back to `choco install innosetup`. No record gives a
reason for choosing version 6 over version 7; it reads as a default that was never
revisited.

What was checked on 2026-12-01:

- The `windows-latest` runner image (Windows Server 2025, image 20261124) ships
  Inno Setup **6.7.1** and nothing newer.
- The vendor recommends Inno Setup 7 (7.1.1, released 2026-10-28). Version 7 can be
  installed beside version 6.
- The installer script compiles **unchanged** with 6.7.4 and with 7.1.1, with the
  same warnings. The choice is not forced by anything in the script.
- The 7.1.1 installer is 13.7 MB, Authenticode-signed by "Pyrsys B.V." and has a
  GitHub release attestation, which `gh release verify-asset` confirmed.

The project owner decided to ship with version 7.

## Decision

- The release workflow builds the installers with Inno Setup 7. Because the runner
  image does not ship it, `scripts/release/install-inno-setup.ps1` installs it.
- That script installs **one pinned version** (`$Version`) and refuses to run the
  installer unless the download matches the pinned SHA-256 (`$Sha256`) and has a
  valid Authenticode signature from the expected publisher. It is the same
  approach as `scripts/release/install-nfpm.sh`.
- Changing the version means changing `$Version` and `$Sha256` together, as
  described in [Rolling Release](../releases.md).

## Alternatives considered

- **Use the runner's Inno Setup 6.7.1.** No download and no install step, which is
  attractive. Rejected: it is the previous major version, and which version the
  workflow builds with would follow whatever the runner image contains on the day,
  not what the project chose.
- **`choco install innosetup`**, which the workflow used as its fallback. Rejected
  because it is not pinned: the version is whatever the package repository serves, a
  later run could build with a different compiler, and the step looked for the
  compiler at a path that names version 6. I did not check which version the package
  serves.
- **Install version 7 without checking the download.** One line shorter. Rejected: a
  compiler that runs in the pipeline that produces the shipped installers should be
  the exact file that was reviewed.
- **Move to `x64compatible` while upgrading.** The compiler suggests it in place of
  the deprecated `x64`. Not done: the two are not the same (it would also allow
  installation on Windows on Arm through emulation), so it is a separate decision
  about supported platforms, not part of a compiler change.

## Consequences

- Both Windows jobs download about 14 MB per run.
- The script fails if the vendor changes the signing publisher. That has happened:
  before 6.4.2 the publisher was "Open Source Developer, Martijn Laan". Check the
  new publisher with the vendor's verification page, then update `$Publisher`.
- Developers get the same compiler with the same script (`-CurrentUser` needs no
  administrator rights).
- The `x64` deprecation warning remains in the compiler output until the
  architecture decision above is made.
