# Rolling Release

Every push to `main` publishes a build of the server and agent (FreeBSD: the
agent only) to the
**`latest`** release on GitHub. It is a pre-release, so GitHub's "Latest" badge
stays free for versioned releases. The tag `latest` always points at the
commit that was built, and the release's assets are replaced on each run.

Download URLs are stable because asset names carry no version:

```text
https://github.com/OMG-Software/TheWatcher/releases/download/latest/<asset>
```

The version is in the package metadata (`0.13.0` plus the workflow run number
as the package release, `0.13.0_<run>` on FreeBSD, so a newer build always
upgrades an older one) and in the release notes.

## Assets

Linux and Windows have exactly two packages, a server package and an agent
package, and both are attached to the release for download. Nothing bundles
the two. The agent is the "client": install it on each monitored host. The
server packages also carry the dashboard bundle. **FreeBSD has an agent package
only:** the server is written in Rust for Linux and Windows
([ADR-0010](adr/0010-the-server-is-written-in-rust-for-linux-and-windows.md)),
so run the server on Linux or Windows and monitor FreeBSD hosts with the
agent.

| Platform | Assets (`<arch>` is `x86_64` or `aarch64`) |
| --- | --- |
| Debian 12 | `thewatcher-{server,agent}-debian-12-<arch>.deb` |
| Ubuntu 22.04 | `thewatcher-{server,agent}-ubuntu-22.04-<arch>.deb` |
| Ubuntu 24.04 | `thewatcher-{server,agent}-ubuntu-24.04-<arch>.deb` |
| Fedora 43 | `thewatcher-{server,agent}-fedora-43-<arch>.rpm` |
| Rocky Linux 9 (RHEL 9 family) | `thewatcher-{server,agent}-rocky-9-<arch>.rpm` |
| openSUSE Tumbleweed | `thewatcher-{server,agent}-opensuse-tumbleweed-<arch>.rpm` |
| Alpine 3.22 | `thewatcher-{server,agent}-alpine-3.22-<arch>.apk` |
| Arch Linux (`x86_64` only) | `thewatcher-{server,agent}-arch-x86_64.pkg.tar.zst` |
| FreeBSD 14 | `thewatcher-agent-freebsd-14-amd64.pkg` (agent only) |
| Windows (`x86_64`) | `thewatcher-{server,agent}-windows-x86_64.exe` (one installer each) |

**Which program is in which package.** The Linux and Windows server packages
carry the **Rust server** (`server-rs`). The Linux agent packages and the
Windows agent installer carry the **Rust agent** (`agent-rs`). The FreeBSD
agent package carries the **C++ agent** (`agent/`), and so does every agent
built from source with Meson. Both agents are named `TheWatcherAgent` and have
the same command line, config and service, so the install scripts and
installers do not tell them apart. The C++ agent is still built and tested in
the Linux, Windows and FreeBSD release builds; on Linux and Windows it is just
not packaged.
| All | `SHA256SUMS` |

Pick the package built for your distro and CPU. Each Linux package is built
natively on that distro, so it links that distro's libraries.

The Windows binaries are built with the shared Visual C++ runtime (`/MD`). Both
installers therefore carry the runtime DLLs (`vcruntime140.dll`,
`msvcp140.dll` and friends, copied from the build toolchain's redistributable
folder) next to the executable, so no separate Visual C++ Redistributable is
needed. Windows 10 or later is required, because the Universal CRT is part of
the operating system.

Verify a download:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

## Installing

The packages are not signed, so each package manager needs to be told to accept
a local file. Replace the file name with the asset you downloaded.

```bash
# Debian, Ubuntu
sudo apt install ./thewatcher-agent-debian-12-x86_64.deb

# Fedora, Rocky Linux
sudo dnf install ./thewatcher-agent-fedora-43-x86_64.rpm

# openSUSE
sudo zypper install --allow-unsigned-rpm ./thewatcher-agent-opensuse-tumbleweed-x86_64.rpm

# Alpine
sudo apk add --allow-untrusted ./thewatcher-agent-alpine-3.22-x86_64.apk

# Arch
sudo pacman -U ./thewatcher-agent-arch-x86_64.pkg.tar.zst

# FreeBSD
sudo pkg add ./thewatcher-agent-freebsd-14-amd64.pkg
```

Package managers install the dependencies listed in the package (the C++
runtime, the package that provides `useradd` (or `openrc` on Alpine) and, for
the server on Linux, `libpq`). The server and the Rust agent link libzmq and
libsodium statically, so those need not be installed.

**Installing sets the service up.** The package creates the service user and the
config, installs a service definition, enables it, starts it, and, for the
server on Linux, opens the agent ports in a running `ufw` or `firewalld`. There
is nothing to configure first, except that an **agent** needs the address of its
server, which an installer cannot guess. Give it in the environment, as in
[Installation](installation.md#installing-a-package):

```bash
sudo THEWATCHER_SERVER=monitor.example.internal ENROLLMENT_TOKEN='paste-the-tenant-token-here' apt install ./thewatcher-agent-debian-12-x86_64.deb
```

Replace the quoted text with the enrollment token of the tenant the agent joins
(the quotes stop the shell reading it as something else). An admin of that tenant
sees the token on the dashboard's Agents page. The agent needs it: the server
refuses a new agent that sends none
([ADR-0021](adr/0021-each-tenant-enrolls-agents-with-its-own-token.md)).

Without `THEWATCHER_SERVER` the service is enabled but not started. The Linux
packages then install `/etc/thewatcher-agent/TheWatcherAgent.conf` with placeholders
for the address and the token: fill them in and start the service. The FreeBSD
package installs no config: finish with its setup helper, as in
[Installation](installation.md#installing-a-package).

On Windows, run `thewatcher-agent-windows-x86_64.exe` or
`thewatcher-server-windows-x86_64.exe` as Administrator. Each creates its
config, registers and starts only its own service and uninstalls independently.
The agent installer asks for the server address and the tenant's enrollment
token (or takes `/SERVER=` and the `ENROLLMENT_TOKEN` environment variable); the server installer also opens
its ports in the Windows firewall.
See [Installation](installation.md#windows-exe-installers).

## What is in the packages

| Item | Linux | FreeBSD (agent only) |
| --- | --- | --- |
| Server binary | `/usr/bin/TheWatcherServer` | none |
| Agent binary | `/usr/bin/TheWatcherAgent` | `/usr/local/bin/TheWatcherAgent` |
| Dashboard bundle (server package) | `/usr/share/thewatcher/dashboard` | none |
| Service definition | systemd unit `/usr/lib/systemd/system/thewatcher-<component>.service` (deb, rpm, Arch) or OpenRC script `/etc/init.d/thewatcher-<component>` (Alpine) | rc.d script `/usr/local/etc/rc.d/thewatcher_agent` |
| Setup helper (one copy per package, so both can be installed together) | `/usr/lib/thewatcher/service-setup-<component>` | `/usr/local/libexec/thewatcher/service-setup-<component>` |
| Agent config to fill in (agent package), copied to `/etc/thewatcher-agent` when there is no config | `/usr/share/thewatcher-agent/TheWatcherAgent.conf` | none |
| Licence | `/usr/share/doc/thewatcher-<component>/` | `/usr/local/share/doc/thewatcher-<component>/` |

The helper is what the packages' install scripts run (it creates the user and
config and enables and starts the service) and what you run to finish an agent
setup; see [Installation](installation.md#linux-and-bsd). The config, the
database and the service user are created at install time, not shipped in the
package, so removing a package keeps them.

Not included yet:

- **Signatures.** Packages and `SHA256SUMS` are unsigned.

Database support differs by platform. The Linux server is built with
PostgreSQL support (the `postgres` cargo feature) and depends on `libpq`; the
build fails if it does not link it. The Windows server is SQLite-only, as in CI.
Build from source with the `postgres` feature for PostgreSQL there
([Build Environment](build-environment.md#postgresql-support-in-the-server)).

## How the pipeline works

`.github/workflows/release.yml` runs on pushes to `main`, on manual dispatch,
and on pull requests that touch the release machinery. Only `main` publishes.

1. **prepare** runs the tooling tests (`release_tool_test.py`, and the tests of
   the service setup helpers, `service_setup_test.py` and
   `freebsd_setup_test.py`, which run them against a fake root with stand-in
   commands; the FreeBSD one covers the agent only), reads the version from `meson.build`, and expands
   `packaging/linux/distros.json` into the build matrix.
2. **dashboard** builds `dashboard/dist` once.
3. **linux** (one job per distro and architecture) builds and runs the full
   `meson test` (the C++ agent and the repository's checks) inside that
   distro's container with `scripts/release/linux-build.sh`. After the Meson
   build and tests, that script installs the Rust toolchain named by
   `RUST_VERSION` with `scripts/release/install-rustup.sh` (a pinned rustup
   whose `rustup-init` must match a sha256 in the script before it runs;
   minimal profile, outside the workspace), builds and tests the workspace with
   `cargo build --release --locked --features thewatcher-server/postgres` and
   `cargo test --release --locked --features thewatcher-server/postgres`
   (libpq's development files come from the setup script; the PostgreSQL tests
   skip, because no release container has a database), and stages
   `target/release/TheWatcherServer` and `TheWatcherAgent`. The script
   fails if the server does not link `libpq`, and if either binary lists libzmq
   or libsodium as a shared library: both are compiled into the Rust binaries,
   so the agent package's `depends` stay glibc, `libstdc++` and `libgcc`, and
   the server's add `libpq`. On Alpine, Rust's musl target would link
   statically, which needs a static `libstdc++` for libzmq and a static libpq;
   the script builds with `-C target-feature=-crt-static` instead, so the
   binaries use the distro's `libstdc++` and libpq. The packages are then made
   with a pinned, checksum-verified [nfpm](https://nfpm.goreleaser.com)
   (`release_tool.py package-scripts` writes the maintainer scripts,
   `nfpm-config` the package definition), then installs the packages into a
   clean container of the same distro. There `smoke-install.sh` checks that both
   binaries report the project version, and `smoke-service.sh` checks that the
   install created the service user, the config and its permissions and the
   enabled service, then runs the server and the agent as their service users
   and checks that the server receives the agent's enrollment request (with the
   server's own token) and the agent sees it pending, and finally runs an
   upgrade. `aarch64` jobs run natively on Arm runners.
4. **installers** compiles both installer scripts against stand-in files in
   about a minute, so a script error fails fast. **windows** waits for it, then
   builds and tests with `meson-build.cmd` (the C++ agent), then builds and
   tests the Rust workspace in the same MSVC environment
   (`cargo build --release --locked`, with the MSVC toolchain pinned by
   `RUST_VERSION`, and no PostgreSQL feature) and stages `TheWatcherServer.exe`
   in `release-stage\server` and `TheWatcherAgent.exe` in `release-stage\agent`,
   which is where the installers read them. The Rust binaries use the default
   dynamic C runtime, so the app-local MSVC runtime DLLs staged next to each
   executable cover them. It builds one Inno Setup installer per component from
   `packaging/windows/TheWatcher.iss` (selected with `THEWATCHER_COMPONENT`).
   The compiler is Inno Setup 7, installed by
   `scripts/release/install-inno-setup.ps1` from a pinned, checksum- and
   signature-verified download, because the runner image only ships version 6.
   It then installs both installers on the runner, checks the running services,
   configs and firewall rule, upgrades the server over itself, and uninstalls.
5. **freebsd** builds and tests the C++ agent in a FreeBSD 14 VM with
   `meson-build-bsd.sh` and creates the agent's `.pkg` with `pkg create`, then
   installs it in the VM and checks the running service, a removal and a
   reinstall (`scripts/release/freebsd-smoke.sh`). There is no FreeBSD server
   package.
6. **publish** needs every job above. It writes `SHA256SUMS`, uploads the
   assets, and only then moves the `latest` tag and rewrites the release notes,
   so a failed upload never advertises a build whose assets did not arrive.
   Last, it deletes assets the new build no longer produces. If `main` has
   moved on since the run started, it publishes nothing, so re-running an old
   run cannot roll `latest` back. GitHub releases have no transactions: an
   upload that fails part way can leave a mix of old and new assets, with the
   one being replaced missing, while the tag and notes still describe the
   previous build. The next run on `main` republishes everything; re-running
   the failed job does too, but only while its commit is still the tip of
   `main`.

The workflow token is read-only everywhere except the publish job. Runs on
`main` are serialised, and a running publish is never cancelled.

Linux release builds pass `-Dwerror=false` to Meson (the C++ agent). `ci.yml` keeps warnings as errors
on one compiler; rolling distros ship newer compilers whose new warnings must
not block a release. They still appear in the job log.

## Repository settings it relies on

- **Immutable releases must be off.** The `latest` release is edited and its
  tag moved on every run.
- **Tag rules must let the workflow update `latest`.** A ruleset that blocks
  updating or deleting tags will make the publish job fail.
- GitHub-hosted Arm runners are used for `aarch64`; they are free for public
  repositories.

## Adding or changing a distro

Edit `packaging/linux/distros.json`; nothing else needs to change.

| Field | Meaning |
| --- | --- |
| `id` | Name used in asset names. Lowercase letters, digits, `.`, `-`. |
| `image` | Container image the build and the install test run in. |
| `format` | `deb`, `rpm`, `apk` or `archlinux`. |
| `arches` | `x86_64`, `aarch64`, or both. |
| `depends` | Runtime package names for both packages, in that distro's naming. |
| `server_depends` | Extra runtime packages for the server (`libpq`). |
| `install_cmd` | Non-interactive command that installs `/pkgs/*` in a clean container. |

The distro must be supported by `scripts/setup-build-env-linux.sh`, which
installs its toolchain. openSUSE Leap 15.x is not used: its `python3` is 3.6,
too old for the Meson that script installs.

To change the nfpm version, update `NFPM_VERSION` and both tarball checksums in
`scripts/release/install-nfpm.sh` together; the values are in the release's
`checksums.txt`.

To change the rustup version the Linux builds install the toolchain with,
update `RUSTUP_VERSION` and the four `SHA256_*` values in
`scripts/release/install-rustup.sh` together: x86_64 and aarch64, each for glibc
(`*-unknown-linux-gnu`) and for musl (`*-unknown-linux-musl`, Alpine). Each
value is in
`https://static.rust-lang.org/rustup/archive/<version>/<target>/rustup-init.sha256`.
The script picks musl when musl's loader (`/lib/ld-musl-<arch>.so.1`) exists.
`release_tool_test.py` checks that choice against the host it runs on, so the
musl side is only tested in the Alpine jobs, where `linux-build.sh` runs it as
part of `meson test`, and is skipped everywhere else. On Alpine (found by
`/etc/alpine-release`), another test fails if the musl test would be skipped:
meson sees only the file's exit status, so a skipped test inside it shows as OK.

To change the Rust toolchain the release builds the server and the agent with, edit
`RUST_VERSION` in the workflow's top-level `env:` in
`.github/workflows/release.yml`. It is the only place: the Linux containers
receive it from there and the Windows job uses it for its rustup install. Keep
it at or above the `rust-version` in `Cargo.toml`. CI tests the current
stable toolchain and the `rust-version` itself (see
[Build environment](build-environment.md#rust-server-and-agent)).

To change the Inno Setup version, update `$Version` and `$Sha256` in
`scripts/release/install-inno-setup.ps1` together. The hash is the installer's
digest on the release page at <https://github.com/jrsoftware/issrc/releases>;
check the file with `gh release verify-asset is-<major>_<minor>_<patch>
innosetup-<version>-x64.exe --repo jrsoftware/issrc` first. Then compile both
installers (`docs/installation.md#windows-exe-installers`) before pushing.

Third-party actions (`ilammy/msvc-dev-cmd`, `vmactions/freebsd-vm`, and in CI
`EmbarkStudios/cargo-deny-action`) are pinned to a full commit SHA with the
release tag in a trailing comment, in every workflow, so their owners cannot
change what runs with the workflow's token. To update one, resolve the new tag
to its commit and replace both; Dependabot proposes such updates weekly. Meson
and Ninja are installed at pinned versions. Downloads use HTTPS only, and the
dashboard is installed with `npm ci --ignore-scripts`. The tests in
`release_tool_test.py` fail if any of these regress.

## Checking changes locally

```bash
python3 scripts/release/release_tool_test.py       # or: meson test --suite release
actionlint .github/workflows/release.yml
```

The Rust workspace is checked by the Rust CI jobs
([Build Environment](build-environment.md#ci-jobs-for-rust)).

The container, nfpm and FreeBSD steps only run on GitHub. A pull request that
changes the release machinery, or what the packages are built from (the
version in `meson.build`, the Rust workspace, the C++ agent and its
subprojects, the dashboard), runs the whole build (without publishing) for
that reason.
