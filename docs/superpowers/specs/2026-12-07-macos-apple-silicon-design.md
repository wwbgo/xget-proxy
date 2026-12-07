# macOS (Apple Silicon) Support Design

Date: 2026-12-07

## Intent

Add complete macOS support for xget-proxy without changing the existing Rust proxy and GUI architecture. macOS users should be able to use the CLI, desktop window and tray, system PAC, Root CA trust management, hosts/SNI transparent mode, and a downloadable release artifact.

The release target is `aarch64-apple-darwin` only. `x86_64-apple-darwin` is explicitly out of scope.

## Goals

- Compile and test the CLI and GUI on macOS Apple Silicon.
- Run the existing forward proxy and hosts/SNI transparent proxy on macOS.
- Manage system PAC settings through macOS network services and restore each service's previous state safely.
- Install, uninstall, and detect the generated Root CA in the macOS user keychain.
- Manage `/etc/hosts` with administrator authorization and flush the macOS DNS cache.
- Make clipboard, opening files/directories, GUI elevation, tray labels, and setup hints work on macOS.
- Build and publish an Apple Silicon macOS archive with SHA-256 checksums from GitHub Actions.
- Add unit tests for platform-independent behavior and macOS command/state parsing where practical.

## Non-goals

- Intel macOS builds.
- A Developer ID-signed or notarized release. The archive will contain a Finder-launchable `.app`, a CLI binary, and usage documentation; document the macOS launch requirements.
- Replacing the current proxy architecture with a Network Extension or system extension.
- Automatically changing all third-party tool trust stores; the OS keychain and existing environment-variable hints remain the supported mechanisms.

## Anti-goals

- Do not silently modify system proxy settings or trust stores outside the explicit install/enable actions.
- Do not assume one fixed macOS network service name such as `Wi-Fi`; enumerate active services and preserve each service's existing PAC URL/state.
- Do not require root for current-user CA installation or normal forward-proxy operation.
- Do not make macOS behavior pretend to be Windows in user-facing labels or generated commands.

## Constraints

- Keep Windows behavior working and avoid changing Windows APIs unless a shared abstraction requires it.
- Avoid adding native Rust framework dependencies where system commands provide stable, inspectable behavior.
- Administrator authorization may be interactive and can fail; errors must be returned with actionable command context.
- System hosts writes need administrator authorization. Mode B scopes privileged-numbered TCP sockets to the loopback interface on macOS and checks that accepted connections target the configured loopback address. Check this on the Apple Silicon runner before changing any hosts entries.
- The GUI currently requests elevation before startup on Windows. On macOS, elevation must be requested only for operations that need it, so normal GUI startup remains a current-user process.
- Existing snapshot/API fields are retained for compatibility; platform-specific names and command strings may be generalized.

## Implementation approach

### Considered options

1. **macOS system-command backend (chosen)**
   Use `osascript` for targeted administrator authorization, `networksetup` for PAC state, `security` for keychain operations, `dscacheutil`/`killall mDNSResponder` for DNS refresh, and `pbcopy`/`open` for desktop integration. This keeps dependencies small and matches the existing Windows command-oriented CA/hosts design.

2. **Objective-C/Security framework bridge**
   Add native Rust bindings for Security, SystemConfiguration, and AppKit. This gives typed APIs but increases dependency, linker, signing, and OS-version complexity without being needed for the first complete port.

3. **CLI-only macOS support**
   Leave desktop integrations unavailable on macOS. This is smaller but fails the requested complete support scope.

The chosen option is 1 because it preserves the current architecture, supports Apple Silicon without extra native crates, and makes failures observable and testable.

## Detailed design

### Platform abstraction

- Keep public CA/controller behavior stable, but rename internal Windows-only helpers to OS-neutral concepts where they are used by shared code.
- Implement `cfg(windows)` and `cfg(target_os = "macos")` backends for:
  - elevation and error display;
  - system PAC store;
  - clipboard and shell opening;
  - Root CA install/uninstall/status.
- Provide explicit unsupported-platform errors for other Unix targets rather than compiling Windows-only imports.

### macOS elevation

- Normal CLI and GUI startup do not relaunch elevated.
- Authorize only fixed-purpose operations: system hosts changes, PAC changes when required, and explicitly requested system-keychain operations. Do not elevate the GUI or launch a user-configured shell helper as root.
- Use absolute system tool paths and pass arguments separately; if AppleScript needs to construct a shell command, quote each argument separately. Escalated hosts operations target only the system hosts file; custom paths use the caller's normal permissions.
- Return cancellation and authorization errors without leaving a partial hosts block.

### System PAC

- Enumerate enabled network services in the current network location using `networksetup -listallnetworkservices`; this includes configured interfaces that may connect later. Skip disabled services and never assume a service named `Wi-Fi`.
- Read each service's PAC URL and enabled state with `networksetup -getautoproxyurl <service>`; save both separately, including any URL configured while PAC was disabled.
- Before changing any service, capture its full PAC state. On partial failure, roll back changes already made and retain any unresolved ownership so the user can retry cleanup.
- On disable/stop, restore only services whose PAC state still matches the state managed by xget-proxy; preserve external changes and leave manual proxy settings untouched. If restoration fails and an owned PAC still references the listener, keep the listener available and report the error.
- If no usable network service is found, return a clear error.
- Keep per-service data in the backend and expose a summary in `SysProxyState` for the UI.

### Root CA

- Keep the generated certificate/key format unchanged.
- User installation uses the user trust domain (no `-d`) and the login keychain; honor any macOS authentication prompt. The CLI's explicit `--machine` operation uses the admin trust domain (`-d`) and the System keychain. The GUI stays restricted to user-domain CA actions.
- Match the exact generated CA by SHA-256 fingerprint and check its trust state, not just the existence of a matching common name. Uninstall removes the matching trust entry and certificate only from the selected domain and keychain.
- Update CLI output and setup hints for macOS (`git`, `curl`, Python/OpenSSL, shell environment variables) while keeping Windows hints unchanged.

### Hosts and DNS

- Use `/etc/hosts` and `127.0.0.1` as the macOS defaults. Keep the Windows `127.0.0.2` default; a custom bind address on macOS must already be configured on the loopback interface.
- Keep the existing managed marker block and idempotent restore behavior; preserve entries outside the managed block. Bind both listeners before changing hosts.
- Authorize only system hosts writes and DNS refresh. Handle normal CLI shutdown and GUI quit by restoring managed state; document how to clean up after forced termination.
- Flush the macOS system DNS cache with `dscacheutil -flushcache` and `killall -HUP mDNSResponder`, reporting failures as warnings where appropriate.

### Desktop integration

- Remove unconditional macOS elevation from the GUI binary.
- Keep `tao`, `wry`, and `tray-icon`; use their macOS backends through existing APIs.
- Use `pbcopy` for clipboard and `open` for files/directories.
- Change Windows-specific tray/menu labels and generated command fields to platform-neutral or macOS-specific text. Keep the existing JSON/API shape so the UI remains compatible.
- Use a macOS-appropriate WebView data directory without mentioning WebView2.

### Build and release

- Add a macOS GitHub Actions job on an Apple Silicon runner, targeting `aarch64-apple-darwin` only.
- Run locked tests and build both `xget-proxy` and `xget-proxy-gui` in release mode.
- Package the CLI, GUI `.app`, `README.md`, and example configuration into a versioned `.tar.gz`; generate a macOS checksum file with a platform-specific name to avoid colliding with the Windows checksum.
- Publish the macOS archive and checksum alongside the existing Windows installer without changing Windows release behavior.
- Add local packaging scripts only if the workflow cannot remain straightforward and reproducible.

## Testing and verification

- Existing Windows tests remain gated to Windows.
- Add cross-platform tests for command construction, managed-state parsing, and hosts behavior.
- Add macOS-only tests for parsers and state transitions that do not require a live keychain or network service.
- On the macOS runner, verify `cargo test --locked --all-targets`, both release binaries, `--version`, the CLI's unprivileged loopback bind on ports 80/443 without editing hosts, the app bundle, and archive checksums.
- Manually verify Finder launch and PAC/CA/hosts operations on a Mac, including cancellation, restore, and external changes. Hosted CI should not mutate its keychain or network configuration.

## Builder decisions

- Only `aarch64-apple-darwin` is built, per the requested release scope.
- The first macOS release is an archive containing a Finder-launchable app rather than a notarized installer.
- The user trust domain is the default. Machine-level CA operations require an explicit CLI flag and administrator authorization.
- PAC management targets all usable macOS network services and restores per-service state rather than assuming a single service.
- The implementation will preserve existing public JSON fields and add only fields needed to express multi-service PAC state.
