---
name: windows-ai-proxy-guard
description: Use when hardening Windows AI clients (Claude Desktop MSIX/Store, embedded claude-code, Claude Code CLI, npm Claude Agent SDK, or companion Electron/agent apps) against direct IP, DNS/SMHNR, WebRTC, QUIC/UDP443, or IPv6 leaks behind a local proxy (v2rayN/Xray/sing-box), when firewall rules break after auto-updates, after switching proxy nodes, or when auditing recent sessions.
---

# Windows AI Proxy Guard

## Overview

Defense-in-depth hardening and leak auditing for Windows AI desktop/CLI clients behind a local proxy (`127.0.0.1`).

**Core principle:** Application proxy settings fail open on proxy restarts, QUIC/UDP fallback, IPv6 fallback, helper child processes, or MSIX auto-updates. Enforce fail-closed loopback-only Windows Firewall rules grouped under a stable prefix, synchronize them via an ancestor-verified `SYSTEM` task, lock proxy routing/DNS order, and audit real logs.

## Requirements & Script Paths

- **OS / Runtime:** Windows 10/11 with Windows PowerShell 5.1+ (or PowerShell 7+); Python 3.8+ required for `audit-proxy-leak.py` (`python -B` avoids writing `.pyc`).
- Always resolve `scripts/` and `references/` relative to this skill's directory (`$SKILL_DIR`), not the caller's working directory.

## Quick Reference

| Goal | Command / Artifact |
| :--- | :--- |
| Run pre-deploy test suite (non-admin) | `powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\tests\verify-skill.ps1"` |
| Preview firewall targets (non-admin) | `powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\sync-ai-firewall-lock.ps1" -OnlyIfChanged -DryRun` |
| Install/update `SYSTEM` auto-sync (admin) | `powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1"` |
| Check status, ACL, hash & log | `powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -Status` |
| Uninstall cleanly (admin, keeps FW rules) | `powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -Uninstall -KeepLogs` |
| Audit recent session (exit `0`/`2`/`3`) | `python -B "$SKILL_DIR\scripts\audit-proxy-leak.py" --v2rayn-dir "<path>" --window-minutes 60` |
| Strict host/browser/CLI hardening audit | `python -B "$SKILL_DIR\scripts\audit-proxy-leak.py" --v2rayn-dir "<path>" --strict-hardening` |
| Routing & remote-DoH DNS blueprint | [references/v2rayn-v5-routing-template.json](references/v2rayn-v5-routing-template.json) |
| Architecture & verified Windows pitfalls | [references/architecture-and-pitfalls.md](references/architecture-and-pitfalls.md) |
| Verification, isolated test & rollback | [references/verification-playbook.md](references/verification-playbook.md) |

## Workflow

1. **Inventory first (read-only).** Run `audit-proxy-leak.py` and `sync-ai-firewall-lock.ps1 -OnlyIfChanged -DryRun` to inspect installed Claude packages (publisher-pinned `Claude_*__pzs8sxrjxfjjc` official MSIX and `AnthropicPBC.Claude_*__fnn82j28hfe8t` Store packages across fixed volumes), helper `.exe` binaries, Desktop embedded `claude-code` binaries (`%LOCALAPPDATA%\Claude-Data\*\claude-code\*\*\*.exe`), global npm Claude Agent SDK binaries (`@anthropic-ai\claude-agent-sdk*\claude.exe`), host SMHNR / browser WebRTC policies, Claude Code privacy flags, proxy config, and active firewall profiles.
2. **Harden proxy routing, DNS, browser WebRTC, and Claude Code env before locking firewall.** Follow [references/v2rayn-v5-routing-template.json](references/v2rayn-v5-routing-template.json) and [references/architecture-and-pitfalls.md](references/architecture-and-pitfalls.md):
   - Place global `block udp/443` (QUIC) **after** LAN/virtual-NIC/game direct rules and **before** AI proxy rules.
   - Force AI + OAuth + Stripe + Intercom + hCaptcha + `sentry.io` domains via `proxy` and remote DoH (`skipFallback: true`); explicitly bind local proxy inbound `listen` to `127.0.0.1`.
   - When TUN coexists with a physical NIC whose DNS points to a local router/ISP, disable Windows SMHNR (`HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution` `DWORD = 1`; effective after reboot/`Dnscache` restart).
   - Lock browser WebRTC policies to `disable_non_proxied_udp` using each browser's actual policy name: **Chrome** uses `WebRtcIPHandlingPolicy`, while **Microsoft Edge** uses `WebRtcLocalhostIpHandling` (Edge ignores `WebRtcIPHandlingPolicy`).
   - In `%USERPROFILE%\.claude\settings.json` (`env`), set `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` alongside `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`, and `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1`.
   - Back up `guiNDB.db` (v6/v7 via `sqlite3.backup()`) or `guiNConfig.json` (v5) before editing, and verify with `xray run -test`.
3. **Deploy fail-closed firewall rules & `SYSTEM` auto-sync (admin).**
   - Default built-in scope locks Claude Desktop (`claude.exe`, `cowork-svc.exe`, all MSIX helper `.exe` files via `-Force`), Desktop embedded `claude-code` (`%LOCALAPPDATA%\Claude-Data\*\claude-code\*\*\*.exe`), Claude Code CLI, and global npm Claude Agent SDK (`@anthropic-ai\claude-agent-sdk*\claude.exe`) to `strict-loopback` (`127.0.0.0/8` + `::1`). Pass `-NpmGlobalDir "<physical-path>"` if `%APPDATA%\npm` was moved via a directory junction; pass `-AllowLanForClaudeSsh` only if direct LAN/`100.64.0.0/10` SSH inside Claude Desktop is explicitly required; pass `-TargetsJson` (see [references/targets.example.json](references/targets.example.json)) for additional apps.
   - Install via `install-firewall-autosync.ps1` so the script, validated targets JSON, and `manifest.json` deploy into an ancestor-verified `%ProgramData%` child directory (purged DACL: `Administrators` owner; `SYSTEM:F`, `Administrators:F`, `Users:RX` only) with XSD-compliant 3-trigger Task Scheduler XML (`AppX EventID=400 +10s`, `Logon +30s`, `Periodic 6h`) and automatic rollback on self-test failure.
4. **Verify end-to-end, post-node-switch consistency, and report boundaries.** Follow [references/verification-playbook.md](references/verification-playbook.md): inspect `-Status`, run the isolated test-prefix `CHANGED` verification (never narrow real Claude rules), confirm `[socks -> proxy]` in access logs, run `audit-proxy-leak.py` (treat exit `2` as leak and `3` as incomplete evidence; add `--strict-hardening` to enforce host/browser/CLI checks), and after switching to a proxy node in another country, verify proxy vs TUN exit consistency, OS/browser timezone alignment, and stale `claude.ai` session/cookie cleanup.

## Common Mistakes

- **Assuming `WindowsApps\Claude_*` means Store only:** Official Anthropic MSIX (`SignatureKind=Developer`) and Store (`SignatureKind=Store`) both install under `WindowsApps` with distinct package family names.
- **Missing embedded `Claude-Data` `claude-code` and global `npm` Agent SDK binaries:** Claude Desktop downloads versioned+hashed `claude.exe` copies into `%LOCALAPPDATA%\Claude-Data\*\claude-code\*\*\`, and global npm packages can embed `@anthropic-ai\claude-agent-sdk*\claude.exe`. Both bypass `WindowsApps`-only rules unless scanned dynamically and retired on upgrade.
- **Setting Chrome's `WebRtcIPHandlingPolicy` under Microsoft Edge policy keys:** Edge ignores `WebRtcIPHandlingPolicy`; Microsoft's official Edge policy name is `WebRtcLocalhostIpHandling` (`REG_SZ = disable_non_proxied_udp`). Verify in `edge://policy`.
- **Leaving Windows SMHNR enabled alongside TUN mode:** Even when the TUN adapter has the lowest metric, Windows `Dnscache` queries all interfaces in parallel unless `DisableSmartNameResolution = 1`, risking DNS leakage to the physical NIC's local router/ISP resolver.
- **Using `icacls ... (OI)(CI) /T /C`:** Strips file ACEs leaving an empty DACL so `SYSTEM` fails with `LastResult=1`. Always purge directory DACL via `.NET DirectorySecurity` and `icacls /reset` child files only.
- **Putting `<Delay>` before `<Subscription>` in `EventTrigger` XML:** Violates Task Scheduler 1.2 XSD even though `[xml]` parses it.
- **Checking only path/RemoteAddress in `-OnlyIfChanged`:** Misses narrowed protocol/port/interface/user filters, disabled firewall profiles, or GPO `AllowLocalFirewallRules=False`.
- **Deploying `SYSTEM` scripts under user-writable ancestors or reading mutable user JSON:** Always restrict deploy directory under `%ProgramData%`, validate ancestor ACLs/reparse points, and copy/hash-verify `-TargetsJson` inside the hardened directory.
- **Sharing one egress IP across host & VM accounts or rapidly hopping countries:** Zero direct leaks do not prevent IP correlation if a local VM proxy uses the same upstream exit node, or behavioral flags when one OAuth session jumps continents within minutes with a mismatched OS/browser timezone.
