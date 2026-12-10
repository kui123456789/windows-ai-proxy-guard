# windows-ai-proxy-guard

**Fail-closed Windows proxy hardening, MSIX/Store auto-sync firewall lock, and privacy-scrubbed leak-audit Agent Skill** for Claude Desktop, Claude Code CLI, and companion Electron/AI apps behind `v2rayN` / `Xray` / `sing-box`.

[English Overview](#overview) | [中文说明](#中文说明) | [排查与踩坑复盘](#排查过程与踩坑复盘)

---

## Overview

Application-level proxy settings on Windows fail open on proxy restarts, QUIC (`UDP/443`) or IPv6 fallback, unguarded helper child processes, or MSIX/Store auto-updates that relocate `claude.exe` into a new versioned `WindowsApps` directory.

**What this Skill does:** Once installed into Claude Code, Codex CLI, Cursor, or Antigravity, your agent can execute the entire Windows proxy-isolation lifecycle for you—**inventory current state -> harden proxy routing & remote DoH -> lock outbound firewall rules (fail-closed) -> install ACL-hardened `SYSTEM` auto-sync -> audit real logs after chat sessions**.

`windows-ai-proxy-guard` packages this four-layer defense into a portable Agent Skill (zero external third-party packages; requires **Windows 10/11**, **Windows PowerShell 5.1+ or PowerShell 7+**, and **Python 3.8+** for the leak auditor):

1. **Fail-Closed Outbound Firewall Synchronizer** (`scripts/sync-ai-firewall-lock.ps1`)
   - Manages rules under `-Group $RulePrefix` with stable path-hashed rule IDs so coexisting MSIX/Store versions are created and verified **before** retiring old rules (zero upgrade swap gap).
   - Supports official Anthropic MSIX (`Claude_*__pzs8sxrjxfjjc`), Microsoft Store (`AnthropicPBC.Claude_*__fnn82j28hfe8t`) across all fixed volumes (including all helper `.exe` binaries via `-Force`), **Desktop-downloaded embedded `claude-code` (`%LOCALAPPDATA%\Claude-Data\*\claude-code\*\*\*.exe`)**, Claude Code CLI, and **global npm Claude Agent SDK (`@anthropic-ai\claude-agent-sdk*\claude.exe`, direct and nested)**.
   - Optional `-NpmGlobalDir "<physical-path>"` pins a relocated npm directory for `SYSTEM` tasks; `-AllowLanForClaudeSsh` relaxes only `claude-ssh-broker.exe` / `claude-ssh-proxy.exe` to `public-block`; `-TargetsJson` adds custom `static`, `junction-binary`, and `dynamic-glob` targets with strict schema validation.
   - Unified `Test-RuleAligned` check shared by `-OnlyIfChanged` and post-write `VERIFY` across all filter dimensions (`Profile`, `Protocol`, `LocalPort`, `RemotePort`, `LocalAddress`, `RemoteAddress`, `Service`, `InterfaceType`, `InterfaceAlias`, `Package`, `Owner`, `LocalUser`, `RemoteUser`), plus `ActiveStore` and firewall profile enforcement checks.
2. **ACL-Hardened `SYSTEM` Auto-Sync Installer** (`scripts/install-firewall-autosync.ps1`)
   - Restricts deployment to a dedicated child directory under `%ProgramData%` after validating the ancestor chain (zero reparse points, safe parent ACLs).
   - Purges the directory DACL (`BUILTIN\Administrators` owner; strictly `SYSTEM:F`, `Administrators:F`, `Users:RX`), validates & copies optional `-TargetsJson` inside the hardened directory, writes a binding `manifest.json`, verifies SHA-256 parity, registers XSD-compliant 3-trigger Task Scheduler 1.2 XML (`AppX EventID=400 +10s`, `Logon +30s`, `Periodic 6h`), verifies a fresh `SYSTEM` run (`LastResult=0`), and rolls back automatically on failure.
3. **Layered Routing, Remote-DoH DNS & Host Hardening Blueprint** (`references/v2rayn-v5-routing-template.json`, `references/architecture-and-pitfalls.md`)
   - Includes both `routing.rules` (global `block udp/443` after LAN/game direct and **before** AI proxy; explicit `claude.ai`, `anthropic.com`, `clau.de`, `stripe`, `intercom`, `hcaptcha`, `sentry.io`, Google OAuth) and remote-DoH `dns.servers` (`skipFallback: true`) with v2rayN v5 vs v6/v7 notes.
   - Documents Windows SMHNR disablement (`DisableSmartNameResolution=1`), Chrome vs Microsoft Edge WebRTC policy differences (`WebRtcIPHandlingPolicy` vs `WebRtcLocalhostIpHandling`), Claude Code `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, and post-node-switch consistency checks.
4. **Privacy-Scrubbed Leak Auditor** (`scripts/audit-proxy-leak.py`)
   - Read-only Python 3.8+ standard-library auditor inspecting processes, active Claude sockets, WinINet proxy, firewall profiles/rules, embedded `claude-code` & npm SDK firewall coverage, Windows SMHNR, Chrome/Edge WebRTC policies (flagging wrong Edge key names), local timezone metadata, Claude Code privacy flags, DNS cache, Xray `config.json` / rotated access logs, and Claude Desktop system event counts.
   - Never prints raw IPs, emails, UUIDs, URL credentials/queries, raw log lines, or user paths. Machine-readable exit codes: `0` (clean), `2` (leak/bypass or `--strict-hardening` gap detected), `3` (incomplete evidence / collection error).

---

## 中文说明

### 这个 Skill 是做什么用的？
在 Windows 上使用 Claude Desktop 或 Claude Code 时，很多人开了系统代理或 TUN 仍然担心断代理直连、QUIC/IPv6 漏网或客户端静默更新导致防火墙失效。装上这个 Skill 后，你可以直接让 **Claude Code / Codex / Cursor / Antigravity** 自动帮你完成整套闭环：

> **排查现状 → 加固分流与远端 DoH → 锁死出站防火墙（仅放行回环） → 安装 `SYSTEM` 自动同步任务 → 聊完天后脱敏审计日志确认零泄露**

不依赖任何第三方库，既可以作为 Agent Skill 触发，也可以脱离 Agent 直接在本地运行脚本。

### 排查过程与踩坑复盘

这套方案不是拍脑袋写出来的，而是在真实 Windows 11 + `v2rayN` (Xray) + Claude Desktop 环境下逐层排查、实测、并在开源前联合 **Codex CLI 做了三轮只读交叉审查**打磨出来的，几个关键踩坑点如下：

1. **官网下载的 Claude 桌面版也是 MSIX，一升级路径就变**
   - 很多人以为只有微软商店版才装在 `WindowsApps` 下。实测确认 Anthropic 官网 / `winget` 安装包同样封装为 MSIX（`Claude_<ver>_x64__pzs8sxrjxfjjc`，`SignatureKind=Developer`），而商店版是 `AnthropicPBC.Claude_<ver>_x64__fnn82j28hfe8t`（`SignatureKind=Store`）。
   - Windows 防火墙绑定的是 `.exe` 精确路径（不支持通配符），软件一自动更新版本号，旧规则立刻静默失效。因此脚本同时兼容双渠道包名，并挂了 `AppX EventID=400 (+10s)` + 登录 + 定时三重触发自动同步。
2. **安装包里不止主程序和 `cowork-svc.exe`，还藏着 6 个辅助 `.exe`**
   - 拆包检查 `WindowsApps\Claude_*` 发现除主程序与 `cowork-svc.exe` 外，还有 `github-mcp-server.exe`、`chrome-native-host.exe`、`claude-make-data-folder.exe`、`claude-ssh-askpass.exe`、`claude-ssh-broker.exe`、`claude-ssh-proxy.exe`。
   - 为避免后续版本新增或改名辅助程序漏锁，脚本改为动态枚举包内全部 `.exe`（含 `-Force` 隐藏文件），并用路径哈希稳定 ID 实现「先建/验新规则，再退役旧规则」的升级共存保护。
3. **代理分流顺序与伴随域名缺口**
   - `block udp/443`（阻断 QUIC）如果排在 AI 代理规则后面会漏掉 QUIC 探测；必须放在「内网/虚拟网卡/游戏直连之后、AI 代理规则之前」。
   - 通过实测聊天窗口全量 Xray `Vaccess` 日志，发现除 `claude.ai` / `anthropic.com` 外，还会伴随访问 `clau.de`、`*.frame.claudeusercontent.com`、Stripe、Intercom、hCaptcha、Google OAuth 以及 `sentry.io`，这些域均需显式锁进 `proxy` 并用 `skipFallback: true` 固定到远端 DoH，避免落入国内 DoH 或直连兜底。
4. **`SYSTEM` 计划任务踩坑：`icacls ... (OI)(CI) /T /C` 导致 `LastResult=1`**
   - 最初给 `C:\ProgramData` 部署目录加权限时带了 `(OI)(CI) /T /C`：`(OI)(CI)` 对文件非法，`/T` 先清空了子 `.ps1` 的继承权限再报错，`/C` 又吞掉了错误码，结果脚本变成空 DACL，连 `SYSTEM` 自己都 `Access Denied`。
   - 修复为用全新的 `.NET DirectorySecurity` 净化目录 DACL（彻底清除残留 ACE），子文件仅做 `icacls /reset`（带 `takeown /A` 兜底）并做部署后 ACL + SHA-256 双校验。
5. **开源前三轮 Codex CLI 交叉审查补齐的安全边界**
   - 打包前拉起只读 Codex CLI 对整个仓库做了三轮逐行复核，揪出并修复了多个隐蔽工程问题：
     - Python `py_compile` 生成的 `.pyc` 字节码里会残留本机用户名与绝对路径 → 改为 `python -B` 内存 AST 校验并增加零 `.pyc` 断言；
     - Task Scheduler 1.2 XSD 要求 `EventTrigger` 中 `<Subscription>` 必须在 `<Delay>` 之前（仅用 `[xml]` 解析查不出来）；
     - `SYSTEM` 部署路径需限定在 `%ProgramData%` 专用子目录，逐级校验从盘符根到目标的所有祖先非重解析点与白名单 ACL，并用 `manifest.json` 绑定任务与托管文件，防止误删外来文件且支持自检失败自动回滚；
     - `-OnlyIfChanged` 与写后验证需统一校验全部过滤维度（含接口/包/用户过滤）及 `ActiveStore` 实际生效态，临时保护规则必须等到 `ActiveStore` 验证通过后才清理；
     - 审计脚本改用 Win32 `GetSystemDirectoryW` 定位受信任 `powershell.exe`，补齐 IPv6/URL/含空格用户路径脱敏，验证 DNS tag 实际路由指向 `proxy`，并对零证据/查询失败/损坏配置严格返回退出码 `3`（不误报 `CLEAN`）。
6. **更新后二次巡检新抓出的 2 处漏锁 `claude.exe`（Desktop 内置 Code & 全局 npm SDK）**
   - 仅锁 `WindowsApps` 与 `~/.local/bin/claude.exe` 仍会漏掉两类实际联网的二进制：
     - Claude 桌面端内置 Code/Cowork 面板静默下载的 `%LOCALAPPDATA%\Claude-Data\*\claude-code\<版本>\<哈希>\claude.exe`（随内置 CLI 升级路径变动）；
     - 全局 npm 工具包内嵌的 `@anthropic-ai\claude-agent-sdk*\claude.exe`（含嵌套在第三方全局 CLI `node_modules` 中的副本）。
   - 脚本已新增从盘符根起逐级防重解析点的动态扫描与旧规则自动退役；若用户将 `%APPDATA%\npm` 通过目录 Junction 迁到其他本地固定盘，可通过 `-NpmGlobalDir "<物理路径>"` 在 `SYSTEM` 任务中显式钉死物理 WFP 路径。
7. **TUN 模式下 Windows SMHNR 多网卡并发 DNS 与 Edge WebRTC 键名踩坑**
   - **SMHNR 并发 DNS**：即使 TUN 网卡跃点数最低，Windows `Dnscache` 默认仍会向所有网卡并发发 DNS 查询；物理网卡指向本地路由器（国内运营商 DNS）且局域网段绕过 TUN 时，需设置 `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DisableSmartNameResolution = 1`（建议重启生效）。
   - **Microsoft Edge WebRTC 策略名与 Chrome 不同**：Chrome 生效键名是 `WebRtcIPHandlingPolicy`，而微软官方文档明确 Edge 生效键名为 **`WebRtcLocalhostIpHandling`**（值同为 `disable_non_proxied_udp`），填错键名 Edge 会静默忽略。`audit-proxy-leak.py` 已内置自动识别并提示误配。
   - **Claude Code 非必要流量与切节点复核**：建议在 `~/.claude/settings.json` 中补齐 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`，并在切换跨国代理节点后复核代理/TUN 双路径出口一致、系统与浏览器时区对齐以及旧会话 Cookie 清理。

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
   *(可选参数：`-TargetsJson "$SKILL_DIR\references\targets.example.json"`、`-NpmGlobalDir "D:\path\to\npm"`、`-RulePrefix MyGuard`、`-TaskName MyGuard-AutoSync`、`-IntervalHours 4`、`-AllowLanForClaudeSsh`、`-DisableCoworkService`、`-SkipClaudeDesktop`、`-SkipClaudeEmbeddedCode`、`-SkipClaudeNpmSdk`、`-SkipClaudeCli`、`-RequireClaudeCli`。)*
3. **查看状态、ACL 与日志**（存在异常时返回非零退出码 `2`）
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -Status
   ```
4. **会话后脱敏泄露审计**（退出码：`0` 无泄露 / `2` 发现泄露或 `--strict-hardening` 加固缺口 / `3` 证据不足）
   ```powershell
   python -B "$SKILL_DIR\scripts\audit-proxy-leak.py" --v2rayn-dir "D:\path\to\v2rayN" --window-minutes 60
   # 严格模式：同时将 SMHNR / Chrome&Edge WebRTC / Claude Code 隐私开关纳入非零检查
   python -B "$SKILL_DIR\scripts\audit-proxy-leak.py" --v2rayn-dir "D:\path\to\v2rayN" --strict-hardening
   ```
5. **一键卸载计划任务（仅删清单内己方文件，保留防火墙规则、源脚本与未知文件）**
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -Uninstall -KeepLogs
   ```

## License

[MIT](LICENSE)
