# Ubuntu GNOME Support Implementation Plan

> **For agentic workers:** Required sub-skill: use `executing-plans` (or `subagent-driven-development`) to implement this plan. Track progress with the checkboxes below.

**Goal:** Add supported Ubuntu Desktop GNOME support for `x86_64-unknown-linux-gnu`, including CLI, GUI, PAC, Root CA, hosts mode, and `.deb`/tarball releases.

**Architecture:** Keep the shared Rust proxy and WebView UI. Add Linux-specific adapters for GNOME `gsettings`, Ubuntu trust tools, `pkexec`, `xdg-open`, and clipboard. Package the existing two binaries with Ubuntu runtime metadata and preserve Windows/macOS backends.

**Tech stack:** Rust, Tokio, Tao/Wry/tray-icon, GNOME `gsettings`, `trust`/`update-ca-certificates`, `pkexec`, `xdg-open`, `dpkg-deb`, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-07-ubuntu-gnome-design.md`

## Global constraints

- Support Ubuntu Desktop 24.04 LTS and newer GNOME-based Ubuntu Desktop releases.
- Build `x86_64-unknown-linux-gnu` only; do not promise KDE, other distributions, ARM Linux, or other desktop environments.
- Keep normal CLI and GUI unprivileged. Elevate only fixed-purpose system CA, `/etc/hosts`, DNS, and privileged listener operations.
- Never mutate real desktop settings, trust stores, or hosts files in automated tests.
- Preserve Windows and macOS behavior, existing public GUI API fields, and credential isolation.
- Produce `xget-proxy-<version>-ubuntu-amd64.deb`, `xget-proxy-<version>-linux-amd64.tar.gz`, and `SHA256SUMS-linux-amd64.txt`.

## Review focus

- An external GNOME PAC change must not be overwritten or falsely reported as restored; cleanup must remain retryable (Task 2).
- A missing or unsupported Ubuntu trust command must fail with an actionable dependency message and never leave a partially trusted CA (Task 3).
- `pkexec` cancellation or a concurrent hosts edit must leave `/etc/hosts` unchanged and the listener state recoverable (Task 4).
- Linux GUI startup without a tray host must keep the configuration window usable; absence of optional clipboard tools must be reported without crashing (Task 1).
- Package metadata must install/remove both binaries without overwriting user config or invoking privileged operations (Task 5).

## File structure

- `src/linux.rs`, `src/lib.rs`: Linux fixed-purpose command, elevation, clipboard, shell-opening, and session helpers.
- `src/sysproxy.rs`, `src/sysproxy/linux.rs`: GNOME PAC backend and ownership state.
- `src/ca.rs`, `src/ca/linux.rs`, `src/main.rs`, `src/controller.rs`: Ubuntu trust-store operations and public CA behavior.
- `src/hosts.rs`, `src/hosts/linux.rs`, `src/config.rs`: Ubuntu hosts/DNS authorization and defaults.
- `src/gui.rs`, `src/bin/xget-proxy-gui.rs`, `src/ui.html`, `src/cli.rs`: Linux GUI labels, tray fallback, runtime dependency hints, and shell commands.
- `tests/linux_platform.rs`, `tests/linux_hosts.rs`, `tests/gui_api.rs`, `tests/config_rollback.rs`: parser, state, and non-mutating integration coverage.
- `scripts/package-linux.sh`, `scripts/smoke-linux.sh`, `scripts/verify-linux-checksums.sh`, `scripts/test-linux-checksums.sh`: package and release verification.
- `packaging/linux/xget-proxy.desktop`, `packaging/linux/control`, `packaging/linux/postinst`, `packaging/linux/prerm`, `packaging/linux/usr/share/icons/hicolor/256x256/apps/xget-proxy.png`: Debian package metadata and desktop assets.
- `.github/workflows/ci-linux.yml`, `.github/workflows/release.yml`, `README.md`: Ubuntu CI, release publication, and user documentation.

---

### Task 1: Linux desktop platform plumbing

- [ ] Write failing tests for POSIX shell quoting, `xdg-open` argument handling, clipboard tool selection order, Ubuntu session detection, Linux client setup hints, and GUI API compatibility. Add a test that a missing tray host produces a warning state rather than aborting the controller/UI lifecycle.
- [ ] Run `cargo test --locked --lib` and the focused Linux tests; confirm the new platform APIs are absent or fail for the expected reason.
- [ ] Add `src/linux.rs` and Linux `cfg` wiring. Implement fixed-path `/usr/bin/xdg-open`, `/usr/bin/wl-copy`, `/usr/bin/xclip`, `/usr/bin/xsel`, and `pkexec` helpers with argv-separated arguments. Do not add a generic root shell executor.
- [ ] Gate Windows elevation imports/calls to Windows, keep Linux GUI startup unprivileged, make clipboard/open-path operations use Linux tools, and expose POSIX shell command hints. Make tray creation optional on Linux; retain the WebView window if the tray backend/session is unavailable.
- [ ] Rerun focused tests and `cargo test --locked --all-targets`; commit the desktop plumbing.

### Task 2: GNOME PAC backend

- [ ] Write failing parser/state tests for `gsettings get/set` output, mode `none/manual/auto`, quoted PAC URLs, manual proxy preservation, external changes, malformed output, missing `gsettings`, and cleanup retry. Assert that enabling PAC only changes mode and autoconfig URL.
- [ ] Run the focused PAC tests and confirm failure before implementation.
- [ ] Add `src/sysproxy/linux.rs` implementing `PacStore`: read `org.gnome.system.proxy mode`, `autoconfig-url`, and manual values with `/usr/bin/gsettings`; write only the scoped PAC fields; verify readback. Use a session scope token and preserve ownership when external changes occur.
- [ ] Select the Linux backend in `SysProxyManager` without changing Windows/macOS backends. Run PAC operations in blocking tasks from GUI/API paths, retain cleanup-pending snapshot fields, and return actionable errors when no GNOME session or `gsettings` is available.
- [ ] Run focused PAC, controller rollback, GUI API, and full test suites; commit the GNOME PAC backend.

### Task 3: Ubuntu Root CA trust

- [ ] Write failing tests for parsing `trust list`/`trust anchor` output by exact certificate fingerprint, missing `trust`, command failure, user vs machine scope, and same-name different-certificate safety. Test that GUI remains user-only and setup hints include `PIP_CERT`, `CURL_CA_BUNDLE`, and `UV_NATIVE_TLS`.
- [ ] Run the CA-focused tests and confirm failure.
- [ ] Add `src/ca/linux.rs`. User install/uninstall uses `trust anchor` and exact DER SHA-256 matching. Machine install/uninstall uses a fixed `pkexec` helper with `/usr/local/share/ca-certificates/xget-proxy.crt`, runs `update-ca-certificates`, and verifies the exact certificate. Return an explicit message when required commands are absent; never silently copy an untrusted file.
- [ ] Switch shared CA/controller/CLI calls to the OS-neutral CA functions while preserving Windows and macOS behavior. Update Linux store names, status output, and POSIX setup hints.
- [ ] Run CA, GUI API, CLI help/status, and full tests; commit Ubuntu trust support.

### Task 4: Ubuntu hosts, DNS, and transparent mode

- [ ] Write failing tests for `/etc/hosts` ownership, `pkexec` cancellation, concurrent edits, custom hosts paths without privilege escalation, `resolvectl` fallback selection, and SIGTERM/SIGINT restoration. Keep all automated fixtures outside `/etc`.
- [ ] Run focused hosts tests and confirm failure.
- [ ] Add `src/hosts/linux.rs` for fixed-purpose authorized replacement of `/etc/hosts`, preserving ownership/mode and managed ownership tokens. Flush DNS with `resolvectl flush-caches`, then `systemd-resolve --flush-caches` if available; warnings must not undo a successful hosts write.
- [ ] Make Linux defaults use `127.0.0.1` for Mode B, validate loopback binds, register Unix shutdown signals, and ensure GUI/CLI cleanup preserves the listener when restoration fails. Keep custom hosts paths unprivileged.
- [ ] Run hosts/controller/proxy lifecycle tests and full tests; commit Linux transparent mode support.

### Task 5: Ubuntu packaging, CI, and documentation

- [ ] Write checksum and packaging tests first: reject missing/extra/duplicate Linux artifact entries, verify `.deb` control metadata and desktop entry, and verify tarball contains both binaries and documentation.
- [ ] Run those tests against intentionally incomplete fixtures and confirm failure.
- [ ] Implement `scripts/package-linux.sh` and `scripts/smoke-linux.sh`. Build release binaries, create `.deb` with `dpkg-deb`, install desktop entry/icon/control metadata, create the portable tarball, generate `SHA256SUMS-linux-amd64.txt`, and run a non-mutating smoke test (`--version`, archive contents, package metadata). Add the Ubuntu runtime dependency list.
- [ ] Add `.github/workflows/ci-linux.yml` on `ubuntu-24.04` with Rust 1.99.0, locked tests, checksum tests, and package smoke. Extend release build/publish jobs with Linux artifacts while retaining Windows/macOS asset names and checks.
- [ ] Update `README.md` with Ubuntu dependencies, `.deb` installation/removal, portable CLI usage, GNOME PAC, user/machine CA, hosts authorization, and unsupported desktop/distribution scope.
- [ ] Run YAML/Bash syntax validation, Windows full tests, Ubuntu CI-equivalent tests where available, `git diff --check`, and review package contents. Commit Linux packaging and documentation.

## Interfaces

- Task 1 exposes `linux::run_authorized`, `linux::copy_to_clipboard`, `linux::open_in_shell`, and POSIX client command helpers consumed by Tasks 2-5.
- Task 2 keeps `SysProxyManager` and `ControllerSnapshot` public shapes compatible; Task 4 consumes the same cleanup/error lifecycle used by controller stop/restart.
- Task 3 exposes OS-neutral CA functions matching the existing controller/CLI call sites.
- Task 5 consumes the target names and version behavior established by the Linux package scripts; it must not rename Windows/macOS artifacts.

## Verification gate

Before claiming Ubuntu support, run the full test suite, Ubuntu CI, package smoke, and a manual Ubuntu GNOME check covering GUI startup, optional tray absence, PAC takeover/restore, CA trust, hosts authorization/cancellation, and package install/removal. Do not create or move a release tag until the Ubuntu job passes.
