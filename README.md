# windows-ai-proxy-guard

**Fail-closed Windows proxy hardening, MSIX/Store auto-sync firewall lock, and privacy-scrubbed leak-audit Agent Skill** for Claude Desktop, Claude Code CLI, and companion Electron/AI apps behind `v2rayN` / `Xray` / `sing-box`.

[English Overview](#overview) | [中文说明](#中文说明)

---

## Overview

Application-level proxy settings on Windows fail open on proxy restarts, QUIC (`UDP/443`) or IPv6 fallback, unguarded helper child processes, or MSIX/Store auto-updates that relocate `claude.exe` into a new versioned `WindowsApps` directory.

`windows-ai-proxy-guard` packages a hardened, four-layer defense into a portable Agent Skill (zero external third-party packages; requires **Windows 10/11**, **Windows PowerShell 5.1+ or PowerShell 7+**, and **Python 3.8+** for the leak auditor):

1. **Fail-Closed Outbound Firewall Synchronizer** (`scripts/sync-ai-firewall-lock.ps1`)
   - Manages rules under `-Group $RulePrefix` with stable path-hashed rule IDs so coexisting MSIX/Store versions are created and verified **before** retiring old rules (zero upgrade swap gap).
   - Supports both official Anthropic MSIX (`Claude_*__pzs8sxrjxfjjc`) and Microsoft Store (`AnthropicPBC.Claude_*__fnn82j28hfe8t`) across all fixed volumes, dynamically enumerating all helper `.exe` binaries (`-Force`).
   - Optional `-AllowLanForClaudeSsh` relaxes only `claude-ssh-broker.exe` / `claude-ssh-proxy.exe` to `public-block`; optional `-TargetsJson` adds custom `static`, `junction-binary`, and `dynamic-glob` targets with strict schema validation.
   - Unified `Test-RuleAligned` check shared by `-OnlyIfChanged` and post-write `VERIFY` across all filter dimensions (`Profile`, `Protocol`, `LocalPort`, `RemotePort`, `LocalAddress`, `RemoteAddress`, `Service`, `InterfaceType`, `InterfaceAlias`, `Package`, `Owner`, `LocalUser`, `RemoteUser`), plus `ActiveStore` and firewall profile enforcement checks.
2. **ACL-Hardened `SYSTEM` Auto-Sync Installer** (`scripts/install-firewall-autosync.ps1`)
   - Restricts deployment to a dedicated child directory under `%ProgramData%` after validating the ancestor chain (zero reparse points, safe parent ACLs).
   - Purges the directory DACL (`BUILTIN\Administrators` owner; strictly `SYSTEM:F`, `Administrators:F`, `Users:RX`), validates & copies optional `-TargetsJson` inside the hardened directory, writes a binding `manifest.json`, verifies SHA-256 parity, registers XSD-compliant 3-trigger Task Scheduler 1.2 XML (`AppX EventID=400 +10s`, `Logon +30s`, `Periodic 6h`), verifies a fresh `SYSTEM` run (`LastResult=0`), and rolls back automatically on failure.
3. **Layered Routing & Remote-DoH DNS Blueprint** (`references/v2rayn-v5-routing-template.json`)
   - Includes both `routing.rules` (global `block udp/443` after LAN/game direct and **before** AI proxy; explicit `claude.ai`, `anthropic.com`, `clau.de`, `stripe`, `intercom`, `hcaptcha`, `sentry.io`, Google OAuth) and remote-DoH `dns.servers` (`skipFallback: true`) with v2rayN v5 vs v6/v7 notes.
4. **Privacy-Scrubbed Leak Auditor** (`scripts/audit-proxy-leak.py`)
   - Read-only Python 3.8+ standard-library auditor inspecting processes, active Claude sockets, WinINet proxy, firewall profiles/rules, DNS cache, Xray `config.json` / rotated access logs, and Claude Desktop system event counts.
   - Never prints raw IPs, emails, UUIDs, URL credentials/queries, raw log lines, or user paths. Machine-readable exit codes: `0` (clean), `2` (leak/bypass detected), `3` (incomplete evidence / collection error).

---

## 中文说明

### 适用场景与运行要求
- **系统与运行环境**：Windows 10/11、Windows PowerShell 5.1+（兼容 PowerShell 7+）；使用泄露审计器需 **Python 3.8+**（零第三方依赖）。
- **安装到各 Agent**：将本目录复制到对应技能目录即可（以下命令中的 `$SKILL_DIR` 指本 Skill 所在目录，不依赖当前工作目录）：

| Agent / IDE / CLI | 目标路径 |
| :--- | :--- |
| **Claude Code** | `~/.claude/skills/windows-ai-proxy-guard/` |
| **Codex CLI / Gemini CLI / Copilot CLI** | `~/.agents/skills/windows-ai-proxy-guard/` |
| **Antigravity** | `~/.gemini/config/skills/windows-ai-proxy-guard/` |
| **Cursor** | `~/.cursor/skills/windows-ai-proxy-guard/`（或项目内 `.cursor/skills/windows-ai-proxy-guard/`） |

### 快速使用

1. **非管理员预检与自动化测试**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\tests\verify-skill.ps1"
   powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\sync-ai-firewall-lock.ps1" -OnlyIfChanged -DryRun
   ```
2. **管理员 PowerShell 一键部署防火墙锁与 `SYSTEM` 自动同步任务**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1"
   ```
   *(可选参数：`-TargetsJson "$SKILL_DIR\references\targets.example.json"`、`-RulePrefix MyGuard`、`-TaskName MyGuard-AutoSync`、`-IntervalHours 4`、`-AllowLanForClaudeSsh`、`-DisableCoworkService`、`-SkipClaudeDesktop`、`-SkipClaudeCli`、`-RequireClaudeCli`。)*
3. **查看状态、ACL 与日志**（存在异常时返回非零退出码 `2`）
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -Status
   ```
4. **会话后脱敏泄露审计**（退出码：`0` 无泄露 / `2` 发现泄露或策略失效 / `3` 证据不足）
   ```powershell
   python -B "$SKILL_DIR\scripts\audit-proxy-leak.py" --v2rayn-dir "D:\path\to\v2rayN" --window-minutes 60
   ```
5. **一键卸载计划任务（仅删清单内己方文件，保留防火墙规则、源脚本与未知文件）**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -Uninstall -KeepLogs
   ```

## License

[MIT](LICENSE)
