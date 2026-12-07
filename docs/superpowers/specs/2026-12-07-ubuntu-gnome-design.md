# Ubuntu GNOME Desktop Support Design

Date: 2026-12-07

## Intent

Support xget-proxy as a desktop application on current Ubuntu Desktop releases using the GNOME desktop environment. The supported target is Ubuntu 24.04 LTS and newer Ubuntu Desktop releases on `x86_64`; other distributions and KDE are out of scope.

Ubuntu users should be able to use the CLI, desktop GUI, system PAC, Root CA installation, hosts/SNI transparent mode, and packaged downloads without manually adapting Windows or macOS commands.

## Goals

- Build and test `x86_64-unknown-linux-gnu` CLI and GUI binaries on Ubuntu Desktop.
- Run the existing forward proxy and hosts/SNI transparent proxy on Ubuntu.
- Manage the GNOME desktop PAC settings through `gsettings`, preserving unrelated proxy settings and restoring the previous state.
- Install, remove, and report the generated Root CA using Ubuntu's trust-store tooling.
- Request administrator authorization only for system-wide CA, `/etc/hosts`, DNS cache, and privileged listener operations.
- Keep normal GUI startup unprivileged and usable under the common Ubuntu GNOME session.
- Support clipboard, opening files/directories, application menu, and system tray behavior through Linux desktop tools/backends.
- Publish an Ubuntu desktop `.deb`, a portable Linux `x86_64` tarball, and a checksum manifest.
- Preserve Windows, macOS, and existing release behavior.

## Non-goals

- Fedora, Arch, Debian, Alpine, or other distributions as supported release targets.
- KDE Plasma-specific system proxy or tray behavior.
- A Linux kernel transparent-proxy firewall implementation; Mode B remains the existing hosts/SNI model.
- Wayland compositor-specific extensions beyond APIs exposed by the supported Ubuntu GNOME desktop.
- Automatic installation of arbitrary third-party tool certificates or modification of shell startup files.
- ARM Linux builds in the first Ubuntu release.

## Anti-goals

- Do not run the whole GUI or proxy as root.
- Do not silently overwrite existing GNOME manual proxy settings, PAC settings, or unrelated certificate entries.
- Do not assume `sudo` is available inside a GUI process; use a fixed-purpose `pkexec` helper for privileged actions.
- Do not claim support for a Linux desktop just because the Rust binary compiles; GUI runtime dependencies and session integration must be documented and tested.

## Constraints

- Keep the current Rust/Tao/Wry/tray-icon architecture where Linux backends support it.
- Ubuntu GNOME's system proxy settings are user-session settings; PAC management must use the current user's `gsettings` database.
- Root CA trust behavior varies with whether the user or administrator trust domain is selected. The default GUI operation is user trust; `--machine` is an explicit CLI operation requiring authorization.
- `/etc/hosts` and ports below 1024 require administrator privileges on Ubuntu. Existing managed markers and restore guarantees remain mandatory.
- The Ubuntu runner must not mutate a real user's proxy settings, trust store, or hosts file during automated tests.
- Packaging must declare or document runtime packages needed by Wry/WebKitGTK and the tray backend.

## Implementation approach

### Considered options

1. **Ubuntu GNOME native-command backend (chosen)**
   Use `gsettings` for GNOME PAC, `trust`/`update-ca-certificates` for Root CA, `pkexec` for fixed privileged operations, `xdg-open` for files, and `wl-copy`/`xclip`/`xsel` fallbacks for clipboard. Keep the existing Rust proxy and GUI. This is small, observable, and matches Ubuntu's standard desktop tools.

2. **Direct GLib/GNOME and system trust API bindings**
   Add native Rust bindings for GSettings, GLib, and certificate stores. This would reduce shell parsing but add native dependencies and more Ubuntu-version coupling than needed for the first supported target.

3. **CLI-only Ubuntu support**
   Avoid desktop integration and only support `HTTP_PROXY`/`HTTPS_PROXY`. This would be easier to ship but would not satisfy Ubuntu desktop support.

The chosen approach is 1. It keeps platform behavior isolated, avoids elevating the GUI, and makes the Ubuntu release easy to diagnose with standard commands.

## Detailed design

### Linux platform adapters

- Add Linux-specific implementations for elevation, clipboard, opening paths, system PAC, and Root CA operations. Keep Windows and macOS implementations unchanged.
- Make `elevation` compile only on Windows. Linux GUI startup must not relaunch through `pkexec`.
- `open_in_shell` uses `/usr/bin/xdg-open` with an argument passed separately.
- Clipboard tries `/usr/bin/wl-copy` when Wayland is active, then `/usr/bin/xclip`, then `/usr/bin/xsel`; failures are returned with an install hint.
- User-visible command hints use POSIX shell syntax and Ubuntu certificate variables, not PowerShell or Schannel.

### GNOME PAC

- Read and write the current user's `org.gnome.system.proxy` settings with `gsettings`.
- Capture the current mode, `autoconfig-url`, and relevant manual proxy values before takeover.
- Enable by setting `mode=auto` and the local PAC URL. Disable by restoring the captured mode and values.
- Before restore, verify that the PAC settings still match the values written by xget-proxy. Preserve changes made by another application and expose a cleanup-pending state for retry.
- Use a single scoped state token for the current desktop session. If `gsettings` is unavailable or no GNOME session is detected, return an actionable error and keep the forward proxy running.
- Do not change manual proxy values when managing PAC.

### Root CA

- User install: import the exact generated certificate into the current user's trust domain using `trust anchor` where available; verify by certificate fingerprint.
- Machine install: use a fixed `pkexec` operation to place the exact certificate under `/usr/local/share/ca-certificates/xget-proxy.crt`, run `update-ca-certificates`, and verify the resulting trust state. Never pass a user-controlled destination to the privileged helper.
- User uninstall removes only the matching certificate from the user trust store. Machine uninstall removes only the managed file/fingerprint and refreshes the system store.
- If the Ubuntu image lacks `trust`, return an explicit dependency hint rather than silently copying a certificate to an untrusted location.
- Keep `ca status` and GUI status exact; a same-name unrelated certificate must not count as installed.

### Hosts and transparent mode

- Keep `/etc/hosts` as the default path and preserve the existing managed block and ownership token behavior.
- Use `pkexec` for canonical `/etc/hosts` changes and DNS refresh. Custom hosts paths use normal caller permissions and do not invoke privilege escalation.
- Flush DNS using available Ubuntu commands (`resolvectl flush-caches`, then `systemd-resolve --flush-caches` where present); report unavailable cache refresh as a warning after a successful hosts write.
- Bind listeners before changing hosts. Keep loopback-only validation and restore state on normal shutdown, SIGINT, SIGTERM, and GUI quit.
- Use Ubuntu's normal privileged-port behavior; document that Mode B requires authorization.

### GUI and desktop dependencies

- Keep the existing Tao/Wry window and tray/menu architecture. Build on Ubuntu GNOME with the system WebKitGTK backend.
- Use a Linux application menu/tray label rather than Windows taskbar or macOS menu-bar wording.
- The `.deb` declares the runtime packages needed by the selected Wry/WebKitGTK and tray backend. The README lists the same packages for portable tarball users.
- GUI CA/PAC/hosts operations run in blocking tasks and never block the event loop.
- If no tray host is available, keep the configuration window usable and expose an explicit warning; do not fail normal proxy CLI operation.

### Packaging and release

- Target `x86_64-unknown-linux-gnu` only.
- Build a versioned `.deb` containing `xget-proxy` and `xget-proxy-gui`, a desktop entry, icon, and dependency metadata.
- Build `xget-proxy-<version>-linux-amd64.tar.gz` containing both binaries, README, example configuration, and a runtime-dependency note.
- Generate `SHA256SUMS-linux-amd64.txt` covering both Linux artifacts.
- Add Ubuntu CI for locked tests, release binaries, package metadata, `--version`, archive contents, and a non-mutating smoke test. Add Linux artifacts to the existing release publisher without changing Windows or macOS names.
- Do not sign or notarize Linux artifacts in the first release; rely on checksums and GitHub Release provenance.

## Testing and verification

- Add unit tests for `gsettings` output parsing, PAC ownership/restore, Linux command quoting, trust-tool output parsing, and POSIX client hint generation.
- Add tests that prove credential isolation remains unchanged on Linux.
- Run GUI API and proxy lifecycle tests on Ubuntu CI with no real desktop settings mutation.
- Run a native Ubuntu GNOME smoke test for app startup, CLI version, `.deb` installation/removal in a disposable prefix/container where possible, and portable archive contents.
- Manually verify on Ubuntu 24.04 GNOME: PAC takeover/restore, certificate install/uninstall, `--hosts` authorization and cleanup, clipboard, opening config/data paths, and GUI behavior with and without a tray host.

## Decisions

- Supported desktop: Ubuntu Desktop 24.04 LTS and newer GNOME-based Ubuntu Desktop releases.
- Supported architecture: `x86_64-unknown-linux-gnu` only.
- Supported package formats: `.deb` and portable `.tar.gz`.
- Default CA scope: current user; machine trust requires explicit `--machine`.
- Default PAC backend: current user's GNOME `gsettings` database.
- First release does not promise KDE, other distributions, ARM Linux, or code signing.
