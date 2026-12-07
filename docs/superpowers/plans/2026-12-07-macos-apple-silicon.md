# macOS Apple Silicon Implementation Plan

> **For agentic workers:** Use subagent-driven-development or executing-plans to implement one task at a time. Track progress with the checkboxes below.

**Goal:** Ship the CLI, desktop app, PAC integration, Root CA management, and hosts/SNI mode for Apple Silicon Macs.

**Architecture:** Keep the shared Rust proxy, controller, and desktop WebView. Put macOS system operations behind platform adapters; keep authorization separate from the GUI and keep all live privilege tests opt-in.

**Tech stack:** Rust, Tokio, Tao/Wry/tray-icon, macOS system tools, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-07-macos-apple-silicon-design.md`

## Global constraints

- `aarch64-apple-darwin` only; no `x86_64-apple-darwin` build. Keep the existing Windows installer, checksum, and behaviors.
- Keep forward proxy and GUI unprivileged. Never elevate an application binary, arbitrary config path, or user-controlled shell script.
- Never mutate a real hosts file, trust store, or network settings in automated tests.
- Keep existing GUI API fields and the user-only restriction on GUI CA actions. Preserve upstream TLS validation and the existing authenticated loopback control API.

## Review focus

- A PAC write that only partly succeeds must leave enough ownership state to retry cleanup without closing the referenced listener (Task 2).
- A PAC setting changed by another application, or configured but disabled before takeover, must survive release and restart (Task 2).
- A same-name CA from another install must not count as trusted or be removed (Task 3).
- A rejected authorization, concurrent hosts edit, or occupied bind must leave system hosts untouched; do not authorize a custom file (Task 4).
- A bundle quit must use the controller cleanup path, and publishing macOS must not overwrite the Windows checksum or expose an incomplete release (Tasks 1 and 5).

## File boundaries

- `src/elevation.rs`, `src/macos.rs`, `src/lib.rs`: Windows-only startup elevation and a shared, fixed-purpose macOS command adapter.
- `src/gui.rs`, `src/bin/xget-proxy-gui.rs`, `src/ui.html`, `src/cli.rs`, `src/controller.rs`, `src/ui_server.rs`: platform display, desktop behavior, controller operations, GUI API.
- `src/sysproxy.rs`, `src/sysproxy/macos.rs`: common coordinator and per-service macOS PAC backend.
- `src/ca.rs`, `src/ca/macos.rs`, `src/main.rs`: OS-neutral CA commands and macOS keychain behavior.
- `src/hosts.rs`, `src/hosts/macos.rs`, `src/config.rs`, `xget-proxy.example.toml`: hosts editing, DNS refresh, and listener defaults.
- `tests/gui_api.rs`, `tests/config_rollback.rs`, new `tests/macos_hosts.rs`: platform-independent controller and host behavior without system mutations.
- `scripts/package-macos.sh`, `scripts/smoke-macos.sh`, `.github/workflows/ci-macos.yml`, `.github/workflows/release.yml`, `README.md`: bundle creation, CI, release, and usage.

## Verification status

- Implemented on `feat/macos-arm64`, with Windows regression coverage and macOS CI for native tests and package smoke checks.
- Windows `cargo test --locked --all-targets`: 67 passed, 0 failed. Workflow YAML and Bash syntax validated locally.
- The macOS target was type-checked from Windows with two native build scripts bypassed; that does not validate native linking or execution. Native CI and manual authorization, Finder, PAC, Keychain, and hosts checks remain pending.

---

### Task 1: Unprivileged macOS desktop and command plumbing

- [ ] Add tests for platform client commands (macOS `export` with no Schannel, existing Windows commands unchanged), authorization argument quoting (spaces, apostrophes, dollar signs, and newlines), and dispatch of the app Quit action through normal controller shutdown. Keep the existing GUI API operation guards covered in `tests/gui_api.rs`.
- [ ] Run `cargo test --locked --lib` and `cargo test --locked --test gui_api`; confirm the new tests fail before adding the adapter.
- [ ] Make `elevation::relaunch_elevated` and `show_elevation_error` Windows-only at their call sites. In `src/macos.rs` expose a crate-private `run_authorized(operation: AdminOperation<'_>) -> anyhow::Result<String>` backed by absolute `/usr/bin/osascript` and fixed operations (add variants only as used). Pass data as argv and use AppleScript `quoted form of` for each shell argument. No generic root command entry point.
- [ ] Add `copy_to_clipboard` using stdin for `/usr/bin/pbcopy` and `open_in_shell` using an absolute path argument to `/usr/bin/open`. Configure the macOS menu bar icon and focus behavior, route Quit through `shutdown_all`, and use a WKWebView-appropriate data directory. Make shell copy and client setup controls platform-aware while retaining the existing API fields. Keep CA instructions platform-neutral until Task 3.
- [ ] Run the two test commands again and `cargo check --locked --all-targets --target aarch64-apple-darwin` on a Mac. Record any native check that cannot be run locally. Commit the platform plumbing separately.

### Task 2: Transactional per-service PAC

- [ ] Add tests using a fake PAC backend: one service disabled with a saved URL, one enabled with a different URL, one disabled service excluded by enumeration; cancellation on the second write with successful and failed rollback; external PAC or network-location changes during release/restart; no usable services; manual settings unchanged. Assert that a failed cleanup with an owned PAC leaves the proxy running. Include fixtures for spaced and non-ASCII service names and mismatched or malformed `networksetup` output.
- [ ] Run `cargo test --locked --lib sysproxy` and `cargo test --locked --test config_rollback` for the failing tests.
- [ ] Replace URL-only state with crate-private `PacSetting { url: Option<String>, enabled: bool }` and a scoped snapshot keyed by service (`PacSnapshot`); Windows uses a single setting. Keep `SysProxyState` as the display summary. Replace `Result<Option<Option<String>>>` in `SysProxyManager::release_pac` and controller stop/restart with `Result<Option<PacResume>>`, where `PacResume` carries the restored state. `resume_pac(&self, url: &str, previous: &PacResume)` must operate only on unchanged services from that token.
- [ ] In `src/sysproxy/macos.rs`, implement service enumeration and `networksetup` read/write using absolute tools and explicit argv. Track network location with the snapshot; do not apply stale service names in a new location. Capture each before/after state and keep pending ownership on partial writes. Restore only matching states, with readback; surface failed repairs rather than displaying a false success. Keep a listener referenced by unmanaged external settings out of app ownership. Move authorization-dependent calls off the GUI event loop and blocking calls off async request workers.
- [ ] Rerun both suites. Verify that Windows still restores the prior PAC and keeps the listener available after a restore error. Commit the PAC change separately.

### Task 3: Keychain Root CA management

- [ ] Add tests for two certificates with the same subject but different DER fingerprints, installed-but-not-trusted, user vs. admin trust domain, and an authorization failure. Assert that no delete action is built for a nonmatching certificate. In `tests/gui_api.rs`, assert macOS hints omit Schannel but retain the no-revocation-bypass checks.
- [ ] Run `cargo test --locked --lib ca::` and `cargo test --locked --test gui_api` and observe the failing coverage.
- [ ] In `src/ca.rs`, add `install_root_ca(cert_path: &Path, machine: bool) -> Result<String>`, `uninstall_root_ca(cert_path: &Path, machine: bool) -> Result<String>`, `is_root_ca_installed(cert_path: &Path, machine: bool) -> bool`, and platform store display names. Preserve the Windows implementation behind them. Switch `src/main.rs` and `src/controller.rs` to these functions and pass the exact certificate path.
- [ ] In `src/ca/macos.rs` use `/usr/bin/security` for user trust settings in the login keychain and, only with explicit `--machine`, admin trust in the System keychain. Identify the exact CA using its DER SHA-256 and inspect trust settings in the selected domain. Remove trust before deleting the matching certificate from that keychain; report failure without deleting an unrelated certificate. Do not grant trust from the GUI without the user action or accept a machine request from the GUI. Update CLI and GUI CA hints without changing TLS verification.
- [ ] Rerun both test commands. Check help and `ca init` using a scratch config; leave real keychain mutations to manual Mac verification. Commit the CA change separately.

### Task 4: macOS hosts/SNI lifecycle

- [ ] Add tests for the macOS default (`127.0.0.1`), custom hosts path with no privilege request, occupancy before any write, and cancellation/concurrent edit before replacement. Add `tests/macos_hosts.rs` to start `xget-proxy` with a scratch hosts file on high ports, send SIGTERM, and assert exit and restoration; use a separate native smoke for ports 80/443.
- [ ] Run `cargo test --locked --lib hosts::`, `cargo test --locked --test config_rollback`, and on macOS `cargo test --locked --test macos_hosts` for failing checks.
- [ ] In `src/config.rs` and `xget-proxy.example.toml`, use or explain `127.0.0.1` on macOS and retain `127.0.0.2` on Windows. Bind explicit loopback listeners before edits. In `src/hosts/macos.rs`, add `replace_system_hosts(expected: &str, replacement: &str) -> Result<()>`: authorize only the canonical system hosts destination; stage replacement in the root-owned target directory, verify the file has not changed, preserve ownership/mode, and atomically rename. Use fixed tool paths and never accept an arbitrary privileged output path or a mutable staging file from a user-owned directory. Retain direct writes for custom paths. Validate host entries before writing. Flush system DNS after a successful change; avoid prompts for scratch files.
- [ ] Register SIGTERM as well as Ctrl+C on macOS for CLI cleanup in `src/main.rs`. Route normal GUI stop/quit through the existing controller guard and keep the listener available if restoration fails. Expose actionable errors for alias, bind, or authorization failures.
- [ ] Rerun all listed tests. Include the scratch hosts restore test in CI; verify the 80/443 smoke uses no system hosts write. Commit the hosts change separately.

### Task 5: Apple Silicon CI, release, and documentation

- [ ] Write `scripts/smoke-macos.sh` expectations before implementing packaging: ARM64 binaries, exact version for both executables, valid `Info.plist` and `CFBundleExecutable`, valid ad-hoc bundle signature, versioned archive, and checksum from a fresh extraction. Add workflow assertions that draft upload verification includes the Windows installer and both platform checksum assets.
- [ ] Run `bash -n scripts/smoke-macos.sh`; on an Apple Silicon runner, run it against a missing package and confirm a nonzero exit.
- [ ] Implement `scripts/package-macos.sh` to emit `xget-proxy-<version>-macos-arm64.tar.gz` and `SHA256SUMS-macos-arm64.txt`, including the CLI and an ad-hoc signed `.app`. Verify CPU arch, plist/signature, checksums, and bind smoke without touching system settings. Add macOS PR CI with `cargo test --locked --all-targets --target aarch64-apple-darwin`. Extend the tag workflow with an ARM64 build job and a single publisher waiting for Windows and macOS; verify both downloaded artifacts before publishing the draft. Retain Windows filenames and do not clobber existing Windows assets.
- [ ] Update `README.md`: Apple Silicon only, Finder/CLI install, lack of notarization, PAC per-service behavior, user and system CA guidance, hosts defaults/permissions and cleanup after force quit. Include a manual verification checklist for install/uninstall, PAC takeover/restore/cancellation, and hosts startup/cleanup.
- [ ] Run `bash -n` and verify workflow YAML; run `cargo test --locked --all-targets` on Windows and macOS, plus packaging smoke. Run `git diff --check`. Record which Mac-only checks still require CI or a physical Mac. Commit release/docs separately; do not push or publish during implementation.
