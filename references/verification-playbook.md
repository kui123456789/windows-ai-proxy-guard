# Verification & Rollback Playbook

> Run commands relative to the installed skill directory (replace `$SKILL_DIR` with the folder containing `SKILL.md`).

## 1. Pre-Deploy Validation (Non-Admin Safe)

Run the built-in test suite (requires PowerShell 5.1+ or 7+, plus Python 3.8+ for auditor checks):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\tests\verify-skill.ps1"
```

Preview your exact target rules and task XML without mutating the host:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\sync-ai-firewall-lock.ps1" -OnlyIfChanged -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -DryRun
```

Expected: `PRECHECK_OK=True`, `MissingTargets=0`, `DiscoveryErrors=0`, `EnforcementIssues=0`, `DRY_RUN_INSTALL_XML_WELLFORMED=True`, `XPATH_VALID=True`.

## 2. Deploy & Verify `SYSTEM` Self-Test (Admin PowerShell)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1"
```

If your global `%APPDATA%\npm` directory was moved to another local fixed drive via a directory junction, pass `-NpmGlobalDir` so the `SYSTEM` task pins the physical path explicitly without relying on junction resolution:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -NpmGlobalDir "D:\path\to\npm"
```

Expected:
- `Deployed, ACL-purged & SHA256-verified: C:\ProgramData\AiProxyGuard\sync-ai-firewall-lock.ps1`
- `SELF_TEST: NewRun=True State=Ready ... LastResult=0 ActiveRules=<N>`
- `sync.log` records `[CHANGED]` on initial deploy or `[NOOP] all <N> targets aligned ...`

Check health anytime (elevated shell validates task binding + triggers; non-admin validates ACL/hash/log; returns exit code `2` if problems are found):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -Status
```

## 3. Isolated `CHANGED` Auto-Repair Self-Test (Admin PowerShell)

Never weaken or narrow any real Claude rule during testing. Test stale-rule removal (`REMOVE`) and zero-gap narrowed-filter rebuild (`RECREATE_FILTERS`) against an **isolated test prefix and a harmless dummy target binary** (`notepad.exe`), then clean up completely:

```powershell
$testPrefix = 'AiProxyGuardTest'
$testTask   = 'AiProxyGuardTest-AutoSync'
$testJson   = Join-Path $env:TEMP 'aiproxyguard-selftest-targets.json'
@{
    targets = @(
        @{
            kind = 'static'
            name = 'Notepad Probe'
            path = "$env:SystemRoot\System32\notepad.exe"
            scope = 'strict-loopback'
            optional = $false
        }
    )
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $testJson -Encoding UTF8

try {
    # 1. Install isolated test task (skips real Claude targets so production rules are untouched)
    powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" `
        -TaskName $testTask -RulePrefix $testPrefix -TargetsJson $testJson -SkipClaudeDesktop -SkipClaudeCli

    # 2. Inject a stale owned rule in the test group + narrow the test probe rule to TCP only
    New-NetFirewallRule -Name "$testPrefix-stale00000001" -DisplayName "$testPrefix Stale Probe" -Group $testPrefix `
        -Direction Outbound -Action Block -Program 'C:\NoSuchDir\Stale.exe' -Enabled False -Profile Any | Out-Null
    $probeRule = @(Get-NetFirewallRule -Group $testPrefix | Where-Object { $_.DisplayName -eq "$testPrefix Notepad Probe outbound loopback only" })[0]
    Set-NetFirewallRule -Name $probeRule.Name -Protocol TCP

    # 3. Trigger SYSTEM task and verify stale rule deleted & probe rule rebuilt back to Protocol=Any
    $testLog     = "C:\ProgramData\AiProxyGuard-$testTask\sync.log"
    $preLogCount = @(Get-Content $testLog -Encoding UTF8 -ErrorAction SilentlyContinue).Count
    $pre = (Get-ScheduledTaskInfo -TaskPath '\' -TaskName $testTask).LastRunTime
    Start-Sleep -Milliseconds 1500
    Start-ScheduledTask -TaskPath '\' -TaskName $testTask
    $dl = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep -Milliseconds 600
        $st   = [string](Get-ScheduledTask -TaskPath '\' -TaskName $testTask).State
        $info = Get-ScheduledTaskInfo -TaskPath '\' -TaskName $testTask
    } while (($st -eq 'Running' -or $info.LastRunTime -le $pre) -and (Get-Date) -lt $dl)

    $staleLeft = @(Get-NetFirewallRule -Name "$testPrefix-stale00000001" -ErrorAction SilentlyContinue).Count
    $rebuilt   = @(Get-NetFirewallRule -Group $testPrefix | Where-Object { $_.DisplayName -eq "$testPrefix Notepad Probe outbound loopback only" })
    $proto     = if ($rebuilt.Count -eq 1) { ($rebuilt[0] | Get-NetFirewallPortFilter).Protocol } else { "COUNT=$($rebuilt.Count)" }
    $newLogLines   = @(Get-Content $testLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Skip $preLogCount)
    $hasChangedLog = [bool]($newLogLines | Where-Object { $_ -match '\[CHANGED\]' })
    $pass      = ($info.LastTaskResult -eq 0 -and $staleLeft -eq 0 -and $rebuilt.Count -eq 1 -and $proto -eq 'Any' -and $hasChangedLog)
    Write-Host "ISOLATED_CHANGED_TEST: PASS=$pass LastResult=$($info.LastTaskResult) StaleLeft=$staleLeft ProbeProto=$proto HasChangedLog=$hasChangedLog"
    if (-not $pass) { throw "Isolated CHANGED self-test failed." }
} finally {
    powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" `
        -TaskName $testTask -RulePrefix $testPrefix -Uninstall -ForceCleanDir -ErrorAction SilentlyContinue
    Get-NetFirewallRule -Group $testPrefix -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Remove-Item -LiteralPath $testJson -Force -ErrorAction SilentlyContinue
}
```

## 4. Proxy Routing Verification & Post-Chat Leak Audit

1. **Validate generated Xray config before reloading:**
   ```powershell
   $env:XRAY_LOCATION_ASSET = "<v2rayN-dir>\bin"
   & "<v2rayN-dir>\bin\xray\xray.exe" run -test -config "<v2rayN-dir>\binConfigs\config.json"
   ```
2. **Verify selected outbound in Xray access logs (do not rely on HTTP status alone):**
   After probing `https://claude.ai`, `https://accounts.google.com`, and `https://sentry.io` via `127.0.0.1:10808`, confirm your Xray access log shows `[socks -> proxy]` (explicit rule hit, not `>>` fallback and never `direct`), and `api6.ipify.org` is blocked.
3. **Run the read-only, privacy-scrubbed leak auditor (Python 3.8+):**
   ```powershell
   python -B "$SKILL_DIR\scripts\audit-proxy-leak.py" --v2rayn-dir "<v2rayN-dir>" --rule-prefix AiProxyGuard --window-minutes 60
   ```
   Add `--strict-hardening` to enforce host SMHNR, Chrome/Edge WebRTC policy, and Claude Code privacy env flags as exit code `2` checks (and `--npm-global-dir "<physical-path>"` if global npm is relocated).
   Exit codes: `0` = verified clean, `2` = leak/bypass (or strict hardening gap) detected, `3` = incomplete evidence or collection error.
4. **Optional fail-closed offline test:** Temporarily exit your local proxy client (`v2rayN`) and attempt a Claude Desktop request; verify it fails closed with zero public TCP/UDP sockets.

## 4b. Host Hardening & Post-Node-Switch Checklist

Run these checks whenever setting up a machine or switching your proxy exit node to another country:

1. **Disable Windows SMHNR (Admin PowerShell, recommended when TUN coexists with a physical NIC using local/ISP DNS):**
   ```powershell
   New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Force | Out-Null
   New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'DisableSmartNameResolution' -PropertyType DWord -Value 1 -Force | Out-Null
   ```
   *(Back up the key first with `reg export`; reboot Windows so `Dnscache` reloads the policy.)*
2. **Verify Browser WebRTC Policies (note the different policy names for Chrome vs Edge):**
   - **Chrome:** `HKLM` or `HKCU:\SOFTWARE\Policies\Google\Chrome\WebRtcIPHandlingPolicy` (`REG_SZ`) = `disable_non_proxied_udp` (verify in `chrome://policy`).
   - **Microsoft Edge:** `HKLM` or `HKCU:\SOFTWARE\Policies\Microsoft\Edge\WebRtcLocalhostIpHandling` (`REG_SZ`) = `disable_non_proxied_udp` (verify in `edge://policy`; do **not** use Chrome's `WebRtcIPHandlingPolicy`).
3. **Verify Claude Code Non-Essential Traffic Flags (`%USERPROFILE%\.claude\settings.json`):**
   Ensure `env` includes `"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"`, `"DISABLE_TELEMETRY": "1"`, `"DISABLE_ERROR_REPORTING": "1"`, and `"CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1"`.
4. **After Switching to a Node in Another Country:**
   - Confirm explicit loopback proxy (`--proxy http://127.0.0.1:<port>`) and TUN (`--noproxy '*'`) probes to `https://claude.ai/cdn-cgi/trace` exit via the **exact same IPv4** with no IPv6 leak.
   - Check OS/browser timezone alignment against the new node's country if using web/desktop clients.
   - Avoid immediately reusing an active OAuth session or stale `claude.ai` / `cf_clearance` cookies across continents within minutes.

## 5. Rollback Procedures

- **Uninstall scheduled task & manifest-listed deployed files (Admin; keeps firewall rules, source scripts, and any unknown files):**
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File "$SKILL_DIR\scripts\install-firewall-autosync.ps1" -Uninstall -KeepLogs
  ```
- **Remove all firewall rules owned by this tool (Admin):**
  ```powershell
  Get-NetFirewallRule -Group 'AiProxyGuard' | Remove-NetFirewallRule
  ```
- **Restore `v2rayN` routing config:**
  - **v2rayN v6/v7:** Exit `v2rayN`, restore your `sqlite3.backup()` copy over `guiConfigs\guiNDB.db`, and relaunch.
  - **v2rayN v5:** Exit `v2rayN`, restore your backup copy over `guiConfigs\guiNConfig.json`, and relaunch.
