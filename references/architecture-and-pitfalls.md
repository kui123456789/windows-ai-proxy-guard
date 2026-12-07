# Architecture & Windows Pitfalls Reference

## Defense-in-Depth Layers

```text
+-------------------------------------------------------------------+
| Layer 1: App Proxy Settings (WinINet / HTTP_PROXY -> 127.0.0.1)   |
| - Normal traffic uses HTTP CONNECT via local loopback proxy       |
| - Domain names resolve remotely on proxy exit (no local DNS leak) |
+-------------------------------------------------------------------+
                                |
                                v
+-------------------------------------------------------------------+
| Layer 2: Windows Defender Firewall (Fail-Closed Outbound Lock)    |
| - Grouped under -Group $RulePrefix with path-hashed RuleId        |
| - Strict loopback-only (127.0.0.0/8 + ::1):                       |
|   Claude Desktop (claude.exe, cowork-svc.exe, ALL helper .exe)    |
|   + Claude Code CLI (~/.local/bin/claude.exe)                     |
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
| Layer 4: Local Proxy Routing & DNS (v2rayN / Xray / sing-box)     |
| - Explicit listen 127.0.0.1 (omitting listen binds 0.0.0.0)       |
| - IPv6 leak probes -> block; LAN/CGNAT/game -> direct             |
| - QUIC (UDP/443) -> block (AFTER LAN/game direct, BEFORE AI)      |
| - AI + OAuth + Stripe + Intercom + hCaptcha + Sentry -> proxy     |
| - AI DNS pinned to remote DoH (skipFallback: true) via proxy      |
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
