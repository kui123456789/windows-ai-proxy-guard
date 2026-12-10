# Architecture & Windows Pitfalls Reference

## Defense-in-Depth Layers

```text
+-------------------------------------------------------------------+
| Layer 1: App Proxy, Browser WebRTC & Client Privacy Settings      |
| - WinINet / HTTP_PROXY -> 127.0.0.1 (remote DNS on proxy exit)    |
| - Chrome: WebRtcIPHandlingPolicy = disable_non_proxied_udp        |
| - Edge:   WebRtcLocalhostIpHandling = disable_non_proxied_udp     |
| - Claude Code env: CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1     |
|   + DISABLE_TELEMETRY=1 / DISABLE_ERROR_REPORTING=1               |
+-------------------------------------------------------------------+
                                |
                                v
+-------------------------------------------------------------------+
| Layer 2: Windows Defender Firewall (Fail-Closed Outbound Lock)    |
| - Grouped under -Group $RulePrefix with path-hashed RuleId        |
| - Strict loopback-only (127.0.0.0/8 + ::1):                       |
|   Claude Desktop (claude.exe, cowork-svc.exe, ALL helper .exe)    |
|   + Desktop embedded claude-code (%LOCALAPPDATA%\Claude-Data)     |
|   + Claude Code CLI (~/.local/bin/claude.exe)                     |
|   + Global npm Claude Agent SDK (@anthropic-ai/claude-agent-sdk*) |
| - Public-block (allows loopback + RFC1918 + 100.64.0.0/10):       |
|   Optional companion apps via -TargetsJson or -AllowLanForClaudeSsh|
| - Verifies ALL filters + ActiveStore + enabled Firewall profiles  |
+-------------------------------------------------------------------+
                                |
                                v
+-------------------------------------------------------------------+
| Layer 3: Hardened SYSTEM Auto-Sync (Scheduled Task)               |
| - Restricted to a dedicated child dir under %ProgramData%         |
| - Verifies ancestor chain (no reparse points, safe parent ACL)    |
| - Purged DACL: Administrators owner; SYSTEM(F), Admins(F),        |
|   Users(RX); manifest.json binds task URI, principal, and files   |
| - Triggers: AppX EventID=400 (+10s), Logon (+30s), Periodic (6h)  |
| - Atomic rollback on failed upgrade/self-test                     |
+-------------------------------------------------------------------+
                                |
                                v
+-------------------------------------------------------------------+
| Layer 4: Local Proxy Routing, Remote DoH & Windows SMHNR Lock     |
| - Explicit listen 127.0.0.1 (omitting listen binds 0.0.0.0)       |
| - IPv6 leak probes -> block; LAN/CGNAT/game -> direct             |
| - QUIC (UDP/443) -> block (AFTER LAN/game direct, BEFORE AI)      |
| - AI + OAuth + Stripe + Intercom + hCaptcha + Sentry -> proxy     |
| - AI DNS pinned to remote DoH (skipFallback: true) via proxy      |
| - Windows DNSClient: DisableSmartNameResolution = 1 (no SMHNR)    |
+-------------------------------------------------------------------+
```

## Real-World Windows Pitfalls (Verified in Production)

### 1. Official MSIX vs Microsoft Store Claude Desktop
- Installing Claude Desktop from Anthropic's website or `winget` (`Anthropic.Claude`) STILL installs an MSIX package under `WindowsApps\Claude_<ver>_x64__pzs8sxrjxfjjc` (`SignatureKind=Developer`).
- Microsoft Store installs `AnthropicPBC.Claude_<ver>_x64__fnn82j28hfe8t` (`SignatureKind=Store`).
- Both update via Windows AppX deployment (`EventID=400`) and change versioned paths. `sync-ai-firewall-lock.ps1` pins both trusted package families across all fixed local volumes and enumerates hidden/normal helper `.exe` files (`-Force`).

### 2. Why `icacls ... (OI)(CI) /T /C` Breaks SYSTEM Tasks
- `(OI)(CI)` inheritance flags are valid on directories, NOT files. Combining `/T` with `/inheritance:r` strips inherited ACEs from child `.ps1` files, fails on `(OI)(CI)`, and `/C` hides the error—leaving an empty DACL so `SYSTEM` fails with `LastResult=1`.
- **Fix:** Replace the directory DACL via a fresh `.NET DirectorySecurity` object, verify ancestor chain trust under `%ProgramData%`, then reset child files with `icacls /reset` (with `takeown /A` fallback).

### 3. Task Scheduler 1.2 XSD Element Order
- Under Microsoft's Task Scheduler 1.2 XSD (`eventTriggerType`), `<Subscription>` MUST appear **before** `<Delay>`. `[xml]` parsing alone does not validate XSD sequence order.

### 4. Full Filter Fidelity & ActiveStore Enforcement
- Checking only `Program`, `Enabled`, `Direction`, `Action`, and `RemoteAddress` misses rules narrowed by `Protocol`, `LocalPort`, `RemotePort`, `LocalAddress`, `Service`, `InterfaceType`, `InterfaceAlias`, `Package`, `Owner`, `LocalUser`, or `RemoteUser`.
- Persistent rules also do nothing if a Windows Firewall profile is disabled or GPO sets `AllowLocalFirewallRules=False`. Both `NOOP` and post-write `VERIFY` share `Test-RuleAligned` and verify `ActiveStore` + profile enforcement.

### 5. Upgrade Coexistence Window
- Rewriting one canonical rule in place to point at a new version momentarily leaves a still-running older version unguarded. Using stable path-hashed `RuleId`s under `-Group $RulePrefix` ensures all new version rules are created and verified BEFORE any retired old-version rules are removed.
- **Residual boundary:** Scheduled/event-triggered sync still narrows—rather than mathematically eliminates—the sub-10-second race between MSIX extracting a brand-new binary and `EventID=400` + `PT10S` delay firing.

### 6. `SYSTEM` Context & Privilege Boundary Pitfalls
- Under `S-1-5-18`, `$env:USERPROFILE` points to `systemprofile`, NOT the desktop user. Expand `%USERPROFILE%`/`%LOCALAPPDATA%`/`%APPDATA%` deterministically against `-UserHome`.
- Never allow `SYSTEM` to load a user-writable `-TargetsJson` or execute from a user-controllable ancestor path. Deploy only into an ancestor-verified `%ProgramData%` child directory with strict schema validation, ACL enforcement, and a binding `manifest.json`.

### 7. Helper Executables & SSH Tradeoff
- Claude Desktop ships helper binaries (`github-mcp-server.exe`, `chrome-native-host.exe`, `claude-ssh-proxy.exe`, `claude-ssh-broker.exe`, `claude-ssh-askpass.exe`, `claude-make-data-folder.exe`). All are locked `strict-loopback` by default.
- If you explicitly need direct LAN/`100.64.0.0/10` SSH from Claude Desktop, pass `-AllowLanForClaudeSsh` to both scripts (sets `claude-ssh-broker.exe` and `claude-ssh-proxy.exe` to `public-block`, while keeping all public IPs blocked).

### 8. Multi-Account Exit-IP Correlation (VMs / Containers)
- Even with zero direct leaks, running a local VM/sandbox whose own proxy core routes through the same upstream exit node puts both environments on the same public IP. Isolate exit nodes if distinct accounts run on host and VM.

### 9. Desktop Embedded `claude-code` & Global `npm` Claude Agent SDK Binaries
- Claude Desktop downloads its own embedded `claude.exe` into `%LOCALAPPDATA%\Claude-Data\<pkg>\claude-code\<version>\<hash>\claude.exe` for the integrated Code/Cowork pane. Because this binary lives outside `WindowsApps` and rotates version+hash directories silently on self-update, rules covering only `WindowsApps` and `~/.local/bin/claude.exe` leave it unguarded.
- Third-party global npm tools can also bundle `@anthropic-ai\claude-agent-sdk-win32-x64\claude.exe` either directly under `%APPDATA%\npm\node_modules` or nested inside another global package's `node_modules`.
- **Fix:** `sync-ai-firewall-lock.ps1` walks both layouts safely from the drive root (rejecting reparse points on ancestors, `Claude-Data`, SDK dirs, and leaf `.exe` files while skipping unrelated `npm link` wildcard siblings), locks every discovered binary to `strict-loopback` with path-hashed rule IDs, and retires superseded versions only after new rules pass `ActiveStore` verification. If `%APPDATA%\npm` was moved to another local fixed drive via a directory junction, pass `-NpmGlobalDir "<physical-path>"` when installing the `SYSTEM` task so the physical WFP target is pinned explicitly.

### 10. Windows SMHNR (Smart Multi-Homed Name Resolution) Under TUN Mode
- Applications configured to use an HTTP/SOCKS loopback proxy resolve domains remotely on the proxy exit. However, non-proxy-aware processes relying on a TUN adapter (`xray_tun`, `sing-box`, Clash TUN) still query Windows `Dnscache`.
- By default, Windows SMHNR sends parallel DNS queries across **all** active interfaces and accepts the fastest answer. If the physical NIC's DNS still points to a local router/ISP (which typically bypasses TUN via RFC1918 direct routes), DNS requests can leak to the domestic ISP resolver during proxy jitter.
- **Fix:** Set `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution` (`DWORD`) = `1`. `Dnscache` reads this policy on startup, so a full OS reboot is recommended for complete enforcement.

### 11. Microsoft Edge vs Chrome WebRTC Policy Key Name Mismatch
- Chrome / Chromium honors `WebRtcIPHandlingPolicy = disable_non_proxied_udp` under `Software\Policies\Google\Chrome`.
- **Microsoft Edge does NOT use `WebRtcIPHandlingPolicy`.** Per Microsoft Edge Policy documentation, the active policy name under `HKLM` / `HKCU:\SOFTWARE\Policies\Microsoft\Edge` is **`WebRtcLocalhostIpHandling`** (`REG_SZ = disable_non_proxied_udp`).
- Always verify after browser restart via `edge://policy` (status `OK`) and `chrome://policy`. `audit-proxy-leak.py` explicitly detects when the wrong Chrome key name was written under Edge's policy hive.

### 12. Post-Node-Switch Hygiene & Claude Code Non-Essential Traffic
- Switching proxy nodes across countries introduces non-network risk signals even when zero packets leak:
  - **Proxy vs TUN parity:** Verify both explicit loopback proxy and TUN (`--noproxy '*'`) paths exit through the exact same public IPv4 and show zero IPv6/QUIC leakage.
  - **Timezone alignment:** Compare OS/browser timezone against the new exit country's region if accessing `claude.ai` in a browser or timezone-aware desktop client.
  - **Cross-region session jump:** Avoid immediately reusing the same OAuth session or stale `claude.ai` / `cf_clearance` cookies minutes after hopping continents.
- **Claude Code privacy env flags:** In `%USERPROFILE%\.claude\settings.json` (`env`), combine `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` with `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`, and `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1` to suppress background non-core client requests.
