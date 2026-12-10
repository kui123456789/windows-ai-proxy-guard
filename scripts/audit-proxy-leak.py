#!/usr/bin/env python3
"""Read-only, privacy-scrubbed proxy leak auditor for Windows AI clients.

Exit codes:
  0 - All requested checks completed cleanly with zero detected leaks.
  2 - Leak or high-risk bypass detected (e.g. AI direct route, public socket on
      Claude process, AI domain routed to direct DNS, or QUIC direct traffic).
  3 - Incomplete evidence or collection error (e.g. PowerShell failure, missing
      config/log, or unverifiable DNS fallback configuration).

Privacy guarantees:
- Never reads chat content.
- Never prints raw IPv4/IPv6 addresses (other than loopback), emails, UUIDs,
  URL query strings/credentials, raw log lines, or full user filesystem paths.
"""

import argparse
import ctypes
import datetime
import glob
import ipaddress
import json
import os
import re
import subprocess
import sys
import urllib.parse
from collections import Counter

AI_EXACT_OR_SUFFIX_DOMAINS = [
    "claude.ai",
    "claude.com",
    "clau.de",
    "anthropic.com",
    "claudeusercontent.com",
    "statsigapi.net",
    "featuregates.org",
    "stripe.com",
    "stripe.network",
    "stripecdn.com",
    "intercom.io",
    "intercomcdn.com",
    "hcaptcha.com",
    "sentry.io",
    "arkoselabs.com",
    "funcaptcha.com",
    "accounts.google.com",
    "oauth2.googleapis.com",
    "pay.google.com",
    "payments.google.com",
    "challenges.cloudflare.com",
    "turnstile.cloudflare.com",
]

AI_PROBE_SAMPLES = [
    "claude.ai",
    "api.anthropic.com",
    "assets-proxy.anthropic.com",
    "s-cdn.anthropic.com",
    "frame.claudeusercontent.com",
    "clau.de",
    "js.stripe.com",
    "m.stripe.com",
    "r.stripe.com",
    "m.stripe.network",
    "b.stripecdn.com",
    "widget.intercom.io",
    "api-iam.intercom.io",
    "js.intercomcdn.com",
    "js.hcaptcha.com",
    "newassets.hcaptcha.com",
    "ingest.us.sentry.io",
    "accounts.google.com",
    "oauth2.googleapis.com",
    "challenges.cloudflare.com",
    "turnstile.cloudflare.com",
]

VACCESS_RE = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+"
    r"(?:from\s+(?P<src>\S+)\s+)?"
    r"(?P<action>accepted|rejected)\s+"
    r"(?P<target>\S+)"
    r"(?:\s+\[(?P<route>[^\]]+)\])?"
)

# Conservative IPv6 matcher (handles compressed and full IPv6 literals)
IPV6_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Za-z0-9:])")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
# Match user profile paths including usernames containing spaces
USER_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\'\"<>\r\n]+(?=\\|$)", re.IGNORECASE)


def sanitize_url(raw_url: str) -> str:
    try:
        u = urllib.parse.urlsplit(raw_url)
        host = classify_host(u.hostname or "") if u.hostname else "<EMPTY>"
        port = f":{u.port}" if u.port else ""
        return f"{u.scheme}://{host}{port}/<REDACTED>"
    except Exception:
        return "<REDACTED_URL>"


def scrub_text(text: str) -> str:
    out = URL_RE.sub(lambda m: sanitize_url(m.group(0)), text)
    out = USER_PATH_RE.sub(r"<USER_PROFILE>", out)
    out = EMAIL_RE.sub("<EMAIL>", out)
    out = UUID_RE.sub("<UUID>", out)

    def repl_v4(match: re.Match) -> str:
        tok = match.group(0)
        try:
            ip = ipaddress.ip_address(tok)
            if ip.is_loopback:
                return tok
            if ip.is_private or ip.is_link_local:
                return "<PRIVATE_IPv4>"
            if ip in ipaddress.ip_network("100.64.0.0/10"):
                return "<CGNAT>"
            return "<PUBLIC_IPv4>"
        except ValueError:
            return tok

    def repl_v6(match: re.Match) -> str:
        tok = match.group(0)
        if tok == "::1":
            return tok
        try:
            ip = ipaddress.ip_address(tok)
            if ip.version == 6:
                if ip.is_loopback:
                    return "::1"
                if ip.is_private or ip.is_link_local:
                    return "<PRIVATE_IPv6>"
                return "<PUBLIC_IPv6>"
        except ValueError:
            return tok
        return tok

    out = IPV4_RE.sub(repl_v4, out)
    out = IPV6_CANDIDATE_RE.sub(repl_v6, out)
    return out


def emit(line: str) -> None:
    print(scrub_text(line))


def classify_host(host: str) -> str:
    h = host.strip().strip("[]").lower().rstrip(".")
    if not h:
        return "<EMPTY>"
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback:
            return f"<LOOPBACK_v{ip.version}>"
        if ip.is_private or ip.is_link_local:
            return f"<PRIVATE_v{ip.version}>"
        if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
            return "<CGNAT_100.64/10>"
        return f"<PUBLIC_IPv{ip.version}>"
    except ValueError:
        return h


def is_ai_companion_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    for dom in AI_EXACT_OR_SUFFIX_DOMAINS:
        if h == dom or h.endswith("." + dom):
            return True
    return False


def parse_xray_target(target: str):
    m = re.match(r"^(tcp|udp):(\[[^\]]+\]|[^:]+):(\d+)$", target)
    if m:
        return m.group(1), m.group(2).strip("[]"), m.group(3), True
    m = re.match(r"^//(\[[^\]]+\]|[^:/]+):(\d+)$", target)
    if m:
        return "http-connect", m.group(1).strip("[]"), m.group(2), True
    m = re.match(r"^(https?)://([^/\s]+)", target, re.IGNORECASE)
    if m:
        proto = m.group(1).lower()
        try:
            u = urllib.parse.urlsplit(target)
            host = u.hostname or ""
            port = str(u.port or ("443" if proto == "https" else "80"))
            return proto, host, port, bool(host)
        except Exception:
            return proto, "<UNPARSED>", "?", False
    return "unknown", "<UNPARSED>", "?", False


def domain_matches(rule_dom: str, host: str) -> bool:
    rd = rule_dom.strip().lower()
    h = host.strip().lower().rstrip(".")
    if rd.startswith("full:"):
        return h == rd[5:]
    if rd.startswith("domain:"):
        suf = rd[7:]
        return h == suf or h.endswith("." + suf)
    if rd.startswith("keyword:"):
        return rd[8:] in h
    if rd.startswith("regexp:"):
        try:
            return bool(re.search(rd[7:], h))
        except re.error:
            return False
    if rd.startswith("geosite:"):
        return False
    # Xray plain domain entry without prefix is substring match
    return rd in h


def trusted_powershell_path() -> str:
    # Resolve real System32 via Win32 GetSystemDirectoryW instead of trusting mutable env vars
    buf = ctypes.create_unicode_buffer(260)
    n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if n <= 0 or n >= len(buf):
        return ""
    sys32 = os.path.abspath(buf.value)
    return os.path.join(sys32, "WindowsPowerShell", "v1.0", "powershell.exe")


def run_ps(command: str):
    if os.name != "nt":
        return 0, "", "non_windows_host"
    ps_exe = trusted_powershell_path()
    if not ps_exe or not os.path.isfile(ps_exe):
        return 1, "", "trusted_powershell_not_found"
    try:
        # Read script body from stdin and invoke as a ScriptBlock to avoid Windows
        # command-line length limits while writing zero temporary files to disk.
        res = subprocess.run(
            [
                ps_exe,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::InputEncoding=[Text.Encoding]::UTF8; [Console]::OutputEncoding=[Text.Encoding]::UTF8; & ([scriptblock]::Create([Console]::In.ReadToEnd()))",
            ],
            input=command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        return res.returncode, (res.stdout or "").strip(), ("ps_stderr_present" if (res.stderr or "").strip() else "")
    except subprocess.TimeoutExpired:
        return 124, "", "powershell_timeout"
    except OSError:
        return 126, "", "powershell_launch_error"


def audit_windows_runtime(
    rule_prefix: str,
    state: dict,
    npm_global_dir: str = "",
    strict_hardening: bool = False,
) -> None:
    emit("=== 1. Windows Processes, Sockets, Proxy, Firewall & DNS Cache ===")
    if os.name != "nt":
        emit("  (skipped: non-Windows host)")
        state["incomplete"].append("non_windows_host")
        return
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", rule_prefix):
        emit("  [ERROR] Invalid --rule-prefix format.")
        state["incomplete"].append("invalid_rule_prefix")
        return
    if npm_global_dir and (
        not re.match(r"^[A-Za-z]:\\", npm_global_dir)
        or re.search(r'["<>|\*\?\x00-\x1f]', npm_global_dir)
        or re.search(r"(^|\\)\.\.(\\|$)", npm_global_dir)
    ):
        emit("  [ERROR] Invalid --npm-global-dir format.")
        state["incomplete"].append("invalid_npm_global_dir")
        return
    npm_dir_ps = npm_global_dir.replace("'", "''")

    ps_script = f"""
$ErrorActionPreference = 'Stop'
$out = [ordered]@{{
    wininet = $null
    profiles = @()
    rules = $null
    packages = @()
    extraBinaries = $null
    hostHardening = $null
    dnsMatches = @()
    claudeProcesses = @()
    claudeSockets = @()
    proxyProcesses = @()
    errors = @()
}}

$inet = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -ErrorAction SilentlyContinue
$out.wininet = [ordered]@{{
    proxyEnable = [int]($inet.ProxyEnable)
    proxyServer = [string]($inet.ProxyServer)
    hasAutoConfig = (-not [string]::IsNullOrWhiteSpace([string]$inet.AutoConfigURL))
    autoConfigUrl = [string]($inet.AutoConfigURL)
}}

foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {{
    $out.profiles += [ordered]@{{
        name = [string]$p.Name
        enabled = ([string]$p.Enabled -eq 'True')
        logBlocked = ([string]$p.LogBlocked -eq 'True')
        allowLocalRules = [string]$p.AllowLocalFirewallRules
    }}
}}

# Query managed rules via HNetCfg.FwPolicy2 COM (fast, works non-admin, exposes all filter dimensions)
$grpRules = @()
try {{
    $fwPol = New-Object -ComObject HNetCfg.FwPolicy2
    $allFwRules = @($fwPol.Rules)
    $grpRules = @($allFwRules | Where-Object {{ $_.Grouping -eq '{rule_prefix}' }})
    if ($grpRules.Count -eq 0) {{
        $grpRules = @($allFwRules | Where-Object {{ $_.Name -and $_.Name.StartsWith('{rule_prefix} ', [System.StringComparison]::OrdinalIgnoreCase) }})
    }}
}} catch {{
    $out.errors += 'firewall_rules_query_failed'
}}
$missing = 0; $disabled = 0; $narrowed = 0
$coveredPrograms = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($r in $grpRules) {{
    $progPath = [string]$r.ApplicationName
    $hasProg = [bool]((-not [string]::IsNullOrWhiteSpace($progPath)) -and (Test-Path -LiteralPath $progPath -PathType Leaf))
    if (-not $hasProg) {{ $missing++ }}
    # COM constants: Direction 2=Outbound, Action 0=Block, Profiles bitmask 1|2|4=7 (All=0x7FFFFFFF), Protocol 256=Any
    $profOk = (([int]$r.Profiles -band 7) -eq 7)
    $ruleBad = ((-not [bool]$r.Enabled) -or ([int]$r.Action -ne 0) -or ([int]$r.Direction -ne 2) -or (-not $profOk))
    if ($ruleBad) {{ $disabled++ }}
    $lp = [string]$r.LocalPorts
    $rp = [string]$r.RemotePorts
    $la = [string]$r.LocalAddresses
    $sv = [string]$r.ServiceName
    $it = [string]$r.InterfaceTypes
    $ifCount = if ($null -eq $r.Interfaces) {{ 0 }} else {{ @($r.Interfaces).Count }}
    $pkgId = ''; $luOwner = ''; $luAuth = ''; $ruAuth = ''
    try {{ $pkgId = [string]$r.LocalAppPackageId }} catch {{}}
    try {{ $luOwner = [string]$r.LocalUserOwner }} catch {{}}
    try {{ $luAuth = [string]$r.LocalUserAuthorizedList }} catch {{}}
    try {{ $ruAuth = [string]$r.RemoteUserAuthorizedList }} catch {{}}
    $isNarrow = (
        ([int]$r.Protocol -ne 256) -or
        (-not [string]::IsNullOrWhiteSpace($lp) -and $lp -ne '*') -or
        (-not [string]::IsNullOrWhiteSpace($rp) -and $rp -ne '*') -or
        (-not [string]::IsNullOrWhiteSpace($la) -and $la -ne '*') -or
        (-not [string]::IsNullOrWhiteSpace($sv) -and $sv -ne '*') -or
        ($it -ine 'All') -or
        ($ifCount -gt 0) -or
        (-not [string]::IsNullOrWhiteSpace($pkgId)) -or
        (-not [string]::IsNullOrWhiteSpace($luOwner)) -or
        (-not [string]::IsNullOrWhiteSpace($luAuth)) -or
        (-not [string]::IsNullOrWhiteSpace($ruAuth))
    )
    if ($isNarrow) {{ $narrowed++ }}
    if ($hasProg -and -not $ruleBad -and -not $isNarrow) {{
        try {{ [void]$coveredPrograms.Add([System.IO.Path]::GetFullPath($progPath)) }} catch {{}}
    }}
}}
$out.rules = [ordered]@{{ total = $grpRules.Count; missingFile = $missing; disabled = $disabled; narrowed = $narrowed }}

foreach ($pn in @('Claude', 'AnthropicPBC.Claude')) {{
    foreach ($pk in @(Get-AppxPackage -Name $pn -ErrorAction SilentlyContinue)) {{
        $exes = @(Get-ChildItem -LiteralPath $pk.InstallLocation -Filter '*.exe' -Recurse -File -Force -ErrorAction SilentlyContinue)
        $out.packages += [ordered]@{{ name = [string]$pk.Name; version = [string]$pk.Version; signatureKind = [string]$pk.SignatureKind; exeCount = $exes.Count }}
    }}
}}

# Safe discovery of Desktop embedded claude-code & global npm Claude Agent SDK binaries (no paths leaked)
function Find-SafeExes([string]$baseDir, [string]$layout, [string]$filePat, [bool]$recurse, [bool]$skipWildcardLinks) {{
    $found = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $baseDir -PathType Container)) {{ return $found }}
    $baseFull = [System.IO.Path]::GetFullPath($baseDir).TrimEnd('\\')
    $drv = [System.IO.Path]::GetPathRoot($baseFull)
    $bParts = @($baseFull.Substring($drv.Length).Split('\\') | Where-Object {{ $_ }})
    $lParts = @($layout.Split('\\') | Where-Object {{ $_ }})
    $parts = $bParts + $lParts
    $stk = New-Object 'System.Collections.Generic.Stack[object]'
    $stk.Push(@{{ Path = $drv; Index = 0; Optional = $false; WildParent = $false }})
    while ($stk.Count -gt 0) {{
        $nd = $stk.Pop()
        try {{
            $attrs = [System.IO.File]::GetAttributes($nd.Path)
        }} catch {{
            continue
        }}
        if ($attrs -band [System.IO.FileAttributes]::ReparsePoint) {{
            if ($skipWildcardLinks -and $nd.WildParent) {{ continue }}
            continue
        }}
        if (-not ($attrs -band [System.IO.FileAttributes]::Directory)) {{ continue }}
        if ($nd.Index -lt $parts.Count) {{
            $pt = $parts[$nd.Index]
            $isLay = ($nd.Index -ge $bParts.Count)
            $nxt = $nd.Index + 1
            $isLast = ($nxt -eq $parts.Count)
            if ($isLay -and $pt.Contains('*')) {{
                foreach ($d in @(Get-ChildItem -LiteralPath $nd.Path -Directory -Filter $pt -Force -ErrorAction SilentlyContinue)) {{
                    if ($d.Name -like $pt) {{
                        $stk.Push(@{{ Path = $d.FullName; Index = $nxt; Optional = $false; WildParent = (-not $isLast) }})
                    }}
                }}
            }} else {{
                $stk.Push(@{{ Path = (Join-Path $nd.Path $pt); Index = $nxt; Optional = $isLay; WildParent = $false }})
            }}
            continue
        }}
        $ef = if ($recurse) {{ '*' }} else {{ $filePat }}
        foreach ($ch in @(Get-ChildItem -LiteralPath $nd.Path -Filter $ef -Force -ErrorAction SilentlyContinue)) {{
            if ($ch.PSIsContainer) {{
                if ($recurse) {{ $stk.Push(@{{ Path = $ch.FullName; Index = $nd.Index; Optional = $false; WildParent = $false }}) }}
            }} elseif ($ch.Name -like $filePat -and -not ($ch.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {{
                $found.Add([System.IO.Path]::GetFullPath($ch.FullName))
            }}
        }}
    }}
    return $found
}}

$embList = @(Find-SafeExes $env:USERPROFILE 'AppData\\Local\\Claude-Data\\*\\claude-code' '*.exe' $true $false | Sort-Object -Unique)
$embCov = 0
foreach ($ep in $embList) {{ if ($coveredPrograms.Contains($ep)) {{ $embCov++ }} }}

$npmDir = '{npm_dir_ps}'
$npmViaJunction = $false
if ([string]::IsNullOrWhiteSpace($npmDir)) {{
    $defNpm = Join-Path $env:USERPROFILE 'AppData\\Roaming\\npm'
    if (Test-Path -LiteralPath $defNpm) {{
        $ancSafe = $true
        $nDrv = [System.IO.Path]::GetPathRoot($defNpm)
        $nPar = Split-Path -Path $defNpm -Parent
        $wAnc = $nDrv.TrimEnd('\\')
        foreach ($seg in ($nPar.Substring($nDrv.Length).Split('\\') | Where-Object {{ $_ }})) {{
            $wAnc = "$wAnc\\$seg"
            $ai = Get-Item -LiteralPath $wAnc -Force -ErrorAction SilentlyContinue
            if (-not $ai -or ($ai.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {{ $ancSafe = $false; break }}
        }}
        $ni = if ($ancSafe) {{ Get-Item -LiteralPath $defNpm -Force -ErrorAction SilentlyContinue }} else {{ $null }}
        if ($ni -and ($ni.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {{
            if ($ni.LinkType -eq 'Junction') {{
                $tgts = @($ni.Target | Where-Object {{ -not [string]::IsNullOrWhiteSpace([string]$_) }})
                if ($tgts.Count -eq 1) {{
                    $t0 = [string]$tgts[0]
                    if ($t0.StartsWith('\\??\\')) {{ $t0 = $t0.Substring(4) }}
                    $tTrim = $t0.TrimEnd('\\')
                    if ($tTrim -match '^[A-Za-z]:\\\\.+' -and (Test-Path -LiteralPath $tTrim -PathType Container)) {{
                        $ti = Get-Item -LiteralPath $tTrim -Force -ErrorAction SilentlyContinue
                        if ($ti -and -not ($ti.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {{
                            $npmDir = $tTrim
                            $npmViaJunction = $true
                        }}
                    }}
                }}
            }}
        }} elseif ($ni -and $ni.PSIsContainer) {{
            $npmDir = $defNpm
        }}
    }}
}}
$npmSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if (-not [string]::IsNullOrWhiteSpace($npmDir)) {{
    foreach ($nl in @(
        'node_modules\\@anthropic-ai\\claude-agent-sdk*',
        'node_modules\\*\\node_modules\\@anthropic-ai\\claude-agent-sdk*',
        'node_modules\\@*\\*\\node_modules\\@anthropic-ai\\claude-agent-sdk*'
    )) {{
        foreach ($np in @(Find-SafeExes $npmDir $nl 'claude.exe' $false $true)) {{ [void]$npmSet.Add($np) }}
    }}
}}
$npmCov = 0
foreach ($np in $npmSet) {{ if ($coveredPrograms.Contains($np)) {{ $npmCov++ }} }}

$out.extraBinaries = [ordered]@{{
    embeddedTotal = $embList.Count
    embeddedCovered = $embCov
    embeddedUncovered = ($embList.Count - $embCov)
    npmSdkTotal = $npmSet.Count
    npmSdkCovered = $npmCov
    npmSdkUncovered = ($npmSet.Count - $npmCov)
    npmViaJunction = $npmViaJunction
}}

# Host DNS hardening (SMHNR), Chrome/Edge WebRTC policies, and local timezone metadata
function Read-RegStr([string]$regPath, [string]$valName) {{
    try {{
        $it = Get-ItemProperty -LiteralPath $regPath -Name $valName -ErrorAction Stop
        $v = $it.$valName
        if ($null -eq $v) {{ return $null }}
        return [string]$v
    }} catch {{ return $null }}
}}
$smhnrVal = Read-RegStr 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' 'DisableSmartNameResolution'
$tz = [System.TimeZoneInfo]::Local
$out.hostHardening = [ordered]@{{
    smhnrDisable = $smhnrVal
    chromeWebRtcHklm = (Read-RegStr 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome' 'WebRtcIPHandlingPolicy')
    chromeWebRtcHkcu = (Read-RegStr 'HKCU:\\SOFTWARE\\Policies\\Google\\Chrome' 'WebRtcIPHandlingPolicy')
    edgeWebRtcHklm = (Read-RegStr 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' 'WebRtcLocalhostIpHandling')
    edgeWebRtcHkcu = (Read-RegStr 'HKCU:\\SOFTWARE\\Policies\\Microsoft\\Edge' 'WebRtcLocalhostIpHandling')
    edgeWrongKeyHklm = ($null -ne (Read-RegStr 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' 'WebRtcIPHandlingPolicy'))
    edgeWrongKeyHkcu = ($null -ne (Read-RegStr 'HKCU:\\SOFTWARE\\Policies\\Microsoft\\Edge' 'WebRtcIPHandlingPolicy'))
    timeZoneId = [string]$tz.Id
    timeZoneOffset = [string]$tz.BaseUtcOffset
}}

try {{ $out.dnsMatches = @(Get-DnsClientCache -ErrorAction Stop | Select-Object -ExpandProperty Entry -Unique) }} catch {{ $out.errors += 'dns_cache_query_failed' }}

$allProcs = @()
try {{ $allProcs = @(Get-CimInstance Win32_Process -ErrorAction Stop) }} catch {{ $out.errors += 'win32_process_query_failed' }}
$claudePids = New-Object 'System.Collections.Generic.HashSet[int]'
$pidName = @{{}}
foreach ($pr in $allProcs) {{
    $pidName[[int]$pr.ProcessId] = [string]$pr.Name
    if ($pr.Name -match '^(claude|cowork|claude-ssh|github-mcp|chrome-native-host)' -or ($pr.ExecutablePath -and ($pr.ExecutablePath -match '\\\\WindowsApps\\\\(?:AnthropicPBC\\.)?Claude_' -or $pr.ExecutablePath -match '\\\\Claude-Data\\\\[^\\\\]+\\\\claude-code\\\\' -or $pr.ExecutablePath -match '\\\\@anthropic-ai\\\\claude-agent-sdk'))) {{
        [void]$claudePids.Add([int]$pr.ProcessId)
        $out.claudeProcesses += [string]$pr.Name
    }} elseif ($pr.Name -match '^(v2rayN|xray|sing-box|mihomo)\\.exe$') {{
        $out.proxyProcesses += [string]$pr.Name
    }}
}}
# Include direct children of Claude processes
foreach ($pr in $allProcs) {{
    if ($claudePids.Contains([int]$pr.ParentProcessId) -and -not $claudePids.Contains([int]$pr.ProcessId)) {{
        [void]$claudePids.Add([int]$pr.ProcessId)
        $out.claudeProcesses += ("child:" + [string]$pr.Name)
    }}
}}
if ($claudePids.Count -gt 0) {{
    try {{
        foreach ($tc in @(Get-NetTCPConnection -ErrorAction Stop)) {{
            if ($claudePids.Contains([int]$tc.OwningProcess)) {{
                $out.claudeSockets += [ordered]@{{ proto = 'tcp'; proc = $pidName[[int]$tc.OwningProcess]; state = [string]$tc.State; remote = [string]$tc.RemoteAddress; port = [int]$tc.RemotePort }}
            }}
        }}
    }} catch {{ $out.errors += 'tcp_connection_query_failed' }}
    try {{
        foreach ($ud in @(Get-NetUDPEndpoint -ErrorAction Stop)) {{
            if ($claudePids.Contains([int]$ud.OwningProcess)) {{
                $out.claudeSockets += [ordered]@{{ proto = 'udp'; proc = $pidName[[int]$ud.OwningProcess]; state = 'Bound'; remote = [string]$ud.LocalAddress; port = [int]$ud.LocalPort }}
            }}
        }}
    }} catch {{ $out.errors += 'udp_endpoint_query_failed' }}
}}
$out | ConvertTo-Json -Depth 5 -Compress
"""
    rc, stdout, err_code = run_ps(ps_script)
    if rc != 0 or not stdout:
        emit(f"  [INCOMPLETE] Windows runtime collection failed (rc={rc}, reason={err_code or 'empty_output'}).")
        state["incomplete"].append(err_code or "windows_runtime_query_failed")
        return

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        emit("  [INCOMPLETE] Failed to parse Windows runtime JSON.")
        state["incomplete"].append("windows_runtime_json_invalid")
        return

    for qerr in data.get("errors") or []:
        emit(f"  [INCOMPLETE] Runtime sub-query failed: {qerr}")
        state["incomplete"].append(str(qerr))

    wi = data.get("wininet") or {}
    # Scrub proxyServer to host-class:port only (never print proxy credentials)
    psrv_raw = str(wi.get("proxyServer") or "")
    psrv_safe = sanitize_url("http://" + psrv_raw) if psrv_raw and "://" not in psrv_raw else (sanitize_url(psrv_raw) if psrv_raw else "<none>")
    pac_safe = sanitize_url(str(wi.get("autoConfigUrl") or "")) if wi.get("hasAutoConfig") else "<none>"
    emit(f"  WinINet: ProxyEnable={wi.get('proxyEnable')} ProxyServer={psrv_safe} AutoConfig={pac_safe}")

    for pf in data.get("profiles") or []:
        emit(f"  FirewallProfile: Name={pf.get('name')} Enabled={pf.get('enabled')} LogBlocked={pf.get('logBlocked')} AllowLocalRules={pf.get('allowLocalRules')}")
        if not pf.get("enabled") or str(pf.get("allowLocalRules")) == "False":
            state["leaks"].append(f"firewall_profile_inactive:{pf.get('name')}")

    rl = data.get("rules") or {}
    emit(f"  ManagedRules({rule_prefix}): TOTAL={rl.get('total')} MISSING_FILE={rl.get('missingFile')} DISABLED={rl.get('disabled')} NARROWED={rl.get('narrowed')}")
    if (rl.get("total") or 0) == 0:
        state["incomplete"].append("zero_managed_firewall_rules")
    if (rl.get("missingFile") or 0) > 0 or (rl.get("disabled") or 0) > 0 or (rl.get("narrowed") or 0) > 0:
        state["leaks"].append("firewall_rules_degraded")

    pkgs = data.get("packages") or []
    if not pkgs:
        emit("  ClaudePackages: NONE")
    else:
        for pk in pkgs:
            emit(f"  ClaudePackage: Name={pk.get('name')} Version={pk.get('version')} SignatureKind={pk.get('signatureKind')} ExeCount={pk.get('exeCount')}")

    eb = data.get("extraBinaries") or {}
    emb_tot = int(eb.get("embeddedTotal") or 0)
    emb_cov = int(eb.get("embeddedCovered") or 0)
    emb_unc = int(eb.get("embeddedUncovered") or 0)
    npm_tot = int(eb.get("npmSdkTotal") or 0)
    npm_cov = int(eb.get("npmSdkCovered") or 0)
    npm_unc = int(eb.get("npmSdkUncovered") or 0)
    emit(
        f"  ExtraClaudeBinaries: embedded_code={emb_cov}/{emb_tot} "
        f"npm_sdk={npm_cov}/{npm_tot} npm_via_junction={bool(eb.get('npmViaJunction'))}"
    )
    if (rl.get("total") or 0) > 0 and (emb_unc > 0 or npm_unc > 0):
        emit(
            f"  [ALERT] Unprotected Claude binaries found outside '{rule_prefix}' rules "
            f"(embedded_uncovered={emb_unc}, npm_sdk_uncovered={npm_unc}). Re-run sync-ai-firewall-lock.ps1."
        )
        state["leaks"].append("unprotected_claude_binaries")
    elif emb_unc > 0 or npm_unc > 0:
        emit(
            f"  [INFO] Detected embedded/SDK Claude binaries without active '{rule_prefix}' rules "
            f"(embedded={emb_tot}, npm_sdk={npm_tot})."
        )

    hh = data.get("hostHardening") or {}
    smhnr_raw = hh.get("smhnrDisable")
    smhnr_ok = (str(smhnr_raw) == "1")
    smhnr_disp = str(smhnr_raw) if smhnr_raw is not None else "unset"
    emit(f"  WindowsSMHNR: DisableSmartNameResolution={smhnr_disp} Status={'DISABLED_OK' if smhnr_ok else 'ENABLED_ADVISORY'}")
    if not smhnr_ok:
        emit("  [ADVISORY] Windows Smart Multi-Homed Name Resolution (SMHNR) is not disabled; under TUN mode, non-proxied apps may leak DNS to physical NIC/ISP resolvers.")
        if strict_hardening:
            state["leaks"].append("hardening_gap:smhnr_not_disabled")

    def _eval_webrtc(hklm_val, hkcu_val, wrong_key: bool = False):
        vals = [str(v).strip() for v in (hklm_val, hkcu_val) if v is not None and str(v).strip() != ""]
        if any(v == "disable_non_proxied_udp" for v in vals):
            return "HARDENED"
        if wrong_key:
            return "WRONG_KEY_NAME"
        if vals:
            return "WEAK"
        return "UNSET"

    ch_hklm = hh.get("chromeWebRtcHklm")
    ch_hkcu = hh.get("chromeWebRtcHkcu")
    ch_st = _eval_webrtc(ch_hklm, ch_hkcu)
    emit(f"  BrowserWebRTC(Chrome): Policy=WebRtcIPHandlingPolicy HKLM={ch_hklm or 'unset'} HKCU={ch_hkcu or 'unset'} Status={ch_st}")
    if ch_st != "HARDENED":
        emit("  [ADVISORY] Chrome WebRtcIPHandlingPolicy is not set to disable_non_proxied_udp.")
        if strict_hardening:
            state["leaks"].append("hardening_gap:chrome_webrtc_not_hardened")

    ed_hklm = hh.get("edgeWebRtcHklm")
    ed_hkcu = hh.get("edgeWebRtcHkcu")
    ed_wrong = bool(hh.get("edgeWrongKeyHklm") or hh.get("edgeWrongKeyHkcu"))
    ed_st = _eval_webrtc(ed_hklm, ed_hkcu, wrong_key=ed_wrong)
    emit(
        f"  BrowserWebRTC(Edge): Policy=WebRtcLocalhostIpHandling HKLM={ed_hklm or 'unset'} "
        f"HKCU={ed_hkcu or 'unset'} WrongChromeKeyPresent={ed_wrong} Status={ed_st}"
    )
    if ed_st == "WRONG_KEY_NAME":
        emit("  [WARN] Microsoft Edge ignores Chrome's WebRtcIPHandlingPolicy; set WebRtcLocalhostIpHandling=disable_non_proxied_udp instead.")
        if strict_hardening:
            state["leaks"].append("hardening_gap:edge_webrtc_wrong_policy_key")
    elif ed_st != "HARDENED":
        emit("  [ADVISORY] Microsoft Edge WebRtcLocalhostIpHandling is not set to disable_non_proxied_udp.")
        if strict_hardening:
            state["leaks"].append("hardening_gap:edge_webrtc_not_hardened")

    tz_id = hh.get("timeZoneId") or "unknown"
    tz_off = hh.get("timeZoneOffset") or "unknown"
    emit(f"  SystemTimeZone: Id={tz_id} BaseUtcOffset={tz_off} (advisory: verify alignment after switching proxy country)")

    proxy_procs = Counter(data.get("proxyProcesses") or [])
    claude_procs = Counter(data.get("claudeProcesses") or [])
    emit(f"  RunningProxyProcesses: {dict(proxy_procs) if proxy_procs else 'none'}")
    emit(f"  RunningClaudeProcesses: {dict(claude_procs) if claude_procs else 'none'}")

    sockets = data.get("claudeSockets") or []
    sock_summary = Counter()
    for sk in sockets:
        cls = classify_host(str(sk.get("remote") or ""))
        sock_summary[(sk.get("proc"), sk.get("proto"), sk.get("state"), cls, sk.get("port"))] += 1
        if sk.get("proto") == "tcp" and cls in ("<PUBLIC_IPv4>", "<PUBLIC_IPv6>"):
            state["leaks"].append(f"claude_public_tcp_socket:{sk.get('proc')}:{sk.get('port')}")
    emit(f"  ActiveClaudeSockets: count={len(sockets)}")
    for k, cnt in sock_summary.most_common(20):
        emit(f"    {cnt:4d}  proc={k[0]} proto={k[1]} state={k[2]} addr={k[3]}:{k[4]}")

    dns_hits = sorted({d.lower() for d in (data.get("dnsMatches") or []) if is_ai_companion_host(str(d))})
    emit(f"  LocalDnsCacheAiMatches: COUNT={len(dns_hits)} ITEMS={','.join(dns_hits[:15])}")


def locate_config_and_logs(v2rayn_dir: str, config_override: str, access_log_override: str):
    cfg_path = config_override or ""
    if not cfg_path and v2rayn_dir:
        for cand in [
            os.path.join(v2rayn_dir, "binConfigs", "config.json"),
            os.path.join(v2rayn_dir, "guiConfigs", "config.json"),
            os.path.join(v2rayn_dir, "config.json"),
        ]:
            if os.path.isfile(cand):
                cfg_path = cand
                break

    cfg_obj = None
    cfg_err = None
    if cfg_path and os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8-sig", errors="replace") as f:
                cfg_obj = json.load(f)
        except (OSError, json.JSONDecodeError):
            cfg_err = "proxy_config_parse_error"

    log_files = []
    if access_log_override:
        if os.path.isfile(access_log_override):
            log_files = [access_log_override]
    else:
        # 1. Respect log.access from generated config.json first (supports v5 Vaccess.log and v6/v7 Vaccess_*.txt)
        cfg_access = ((cfg_obj or {}).get("log") or {}).get("access") or ""
        cand_dirs = []
        if cfg_access:
            resolved_access = cfg_access if os.path.isabs(cfg_access) else (os.path.join(v2rayn_dir, cfg_access) if v2rayn_dir else cfg_access)
            if os.path.isfile(resolved_access):
                log_files.append(resolved_access)
            cand_dirs.append(os.path.dirname(resolved_access))
        if v2rayn_dir:
            cand_dirs.extend([os.path.join(v2rayn_dir, "guiLogs"), v2rayn_dir])

        seen = {os.path.normcase(os.path.abspath(p)) for p in log_files}
        for d in cand_dirs:
            if not d or not os.path.isdir(d):
                continue
            for pat in ("Vaccess_*.txt", "Vaccess*.log", "access*.log"):
                for fp in glob.glob(os.path.join(d, pat)):
                    norm = os.path.normcase(os.path.abspath(fp))
                    if norm not in seen and os.path.isfile(fp):
                        seen.add(norm)
                        log_files.append(fp)

    return cfg_path, cfg_obj, cfg_err, sorted(log_files, key=os.path.getmtime)


def resolve_dns_tag_outbound(tag: str, rules: list, default_outbound: str):
    """Determine which outbound handles queries emitted by a tagged Xray DNS server.

    Evaluates routing rules in order:
    - If an earlier rule without inboundTag could match DNS traffic (e.g. IP/domain/port/network rule),
      returns 'direct' if unconditional direct, otherwise 'unknown' (cannot prove pure proxy routing).
    - If the matched rule for `tag` carries extra narrowing predicates (port/network/domain/ip/protocol/process),
      returns 'unknown' because some DNS traffic for `tag` may fall through.
    """
    if not tag:
        return "unknown"
    extra_keys = ("domain", "ip", "port", "sourcePort", "network", "source", "user", "protocol", "attrs", "process")
    for r in rules:
        if r.get("enabled") is False:
            continue
        itags = r.get("inboundTag") or []
        has_extra = any(r.get(k) for k in extra_keys)
        if itags:
            if tag in itags:
                if has_extra:
                    return "unknown"
                return str(r.get("outboundTag") or "unknown")
            continue
        # Earlier rule has NO inboundTag restriction -> may intercept DNS queries before the tag rule
        out_tag = str(r.get("outboundTag") or "unknown")
        if not has_extra:
            return out_tag
        return "unknown"
    return default_outbound or "unknown"


def audit_proxy_config_and_logs(
    v2rayn_dir: str,
    config_override: str,
    access_log_override: str,
    since_dt: datetime.datetime,
    until_dt: datetime.datetime,
    state: dict,
) -> None:
    emit("\n=== 2. Proxy Config (Xray) & Access Log Audit ===")
    cfg_path, cfg, cfg_err, log_files = locate_config_and_logs(v2rayn_dir, config_override, access_log_override)

    if cfg_err:
        emit(f"  [INCOMPLETE] Failed to read or parse proxy config ({cfg_err}).")
        state["incomplete"].append(cfg_err)
    elif cfg is not None:
        for ib in cfg.get("inbounds") or []:
            listen = ib.get("listen")
            # Xray defaults omitted/empty listen to 0.0.0.0 (all interfaces)
            effective_listen = str(listen) if listen not in (None, "") else "0.0.0.0(default)"
            tag = ib.get("tag") or ib.get("protocol") or "unnamed"
            port = ib.get("port") or ""
            binds_all = effective_listen in ("0.0.0.0", "::", "0.0.0.0(default)")
            warn = " [WARN: exposes LAN/all interfaces]" if (binds_all and ib.get("protocol") != "tun") else ""
            emit(f"  Inbound: tag={tag} proto={ib.get('protocol')} listen={effective_listen}:{port}{warn}")

        rules = (cfg.get("routing") or {}).get("rules") or []
        first_quic_idx = None
        first_ai_idx = None
        for idx, r in enumerate(rules):
            if first_quic_idx is None:
                net = str(r.get("network") or "").lower()
                port = str(r.get("port") or "")
                has_extra_scope = bool(r.get("domain") or r.get("ip") or r.get("process"))
                if r.get("outboundTag") == "block" and ("udp" in net) and port == "443" and not has_extra_scope:
                    first_quic_idx = idx
            if first_ai_idx is None and r.get("outboundTag") == "proxy" and any(domain_matches(rd, "claude.ai") for rd in (r.get("domain") or [])):
                first_ai_idx = idx

        order_ok = (first_quic_idx is not None and first_ai_idx is not None and first_quic_idx < first_ai_idx)
        emit(f"  RoutingOrder: total_rules={len(rules)} first_global_quic_block_idx={first_quic_idx} first_claude_proxy_idx={first_ai_idx} QUIC_BEFORE_AI={order_ok}")
        if not order_ok:
            state["incomplete"].append("quic_before_ai_unverified")

        direct_intercepted = []
        uncovered = []
        for dom in AI_PROBE_SAMPLES:
            matched_out = None
            for r in rules:
                rdoms = r.get("domain") or []
                if not rdoms:
                    continue
                if any(domain_matches(rd, dom) for rd in rdoms):
                    matched_out = r.get("outboundTag")
                    break
            if matched_out == "direct":
                direct_intercepted.append(dom)
            elif matched_out != "proxy":
                uncovered.append((dom, matched_out or "fallback"))
        emit(f"  ExplicitAiProxyCoverage: {len(AI_PROBE_SAMPLES) - len(uncovered) - len(direct_intercepted)}/{len(AI_PROBE_SAMPLES)} direct_intercepted={direct_intercepted} fallback_or_other={len(uncovered)}")
        if direct_intercepted:
            state["leaks"].append("routing_direct_intercepts_ai")

        # Strict DNS verification: verify skipFallback AND confirm DNS tag routes to 'proxy'
        dns_cfg = cfg.get("dns")
        outbounds = cfg.get("outbounds") or []
        default_outbound = str(outbounds[0].get("tag") or "") if outbounds and isinstance(outbounds[0], dict) else ""
        if not isinstance(dns_cfg, dict) or not dns_cfg.get("servers"):
            emit("  DnsAudit: STATUS=UNKNOWN (no dns.servers section in config.json)")
            state["incomplete"].append("dns_config_absent")
        else:
            servers = dns_cfg.get("servers") or []
            direct_dns_hits = []
            ai_pinned_remote = set()
            unverified_remote_tags = []
            unscoped_servers = []
            for idx, s in enumerate(servers):
                if isinstance(s, str):
                    unscoped_servers.append((idx, sanitize_url(s) if "://" in s else classify_host(s)))
                    continue
                if not isinstance(s, dict):
                    continue
                tag = str(s.get("tag") or "")
                addr = str(s.get("address") or "")
                doms = s.get("domains") or []
                routed_out = resolve_dns_tag_outbound(tag, rules, default_outbound)
                is_direct = (
                    routed_out == "direct"
                    or "direct" in tag.lower()
                    or "alidns" in addr.lower()
                    or "dnspod" in addr.lower()
                    or addr.startswith("223.5.")
                )
                if not doms:
                    unscoped_servers.append((idx, f"tag={tag or 'none'}->{routed_out}"))
                    if is_direct:
                        direct_dns_hits.append((tag or f"dns[{idx}]", "*ALL_UNSCOPED*"))
                    continue
                for td in AI_PROBE_SAMPLES:
                    if any(domain_matches(rd, td) for rd in doms):
                        if is_direct:
                            direct_dns_hits.append((tag or f"dns[{idx}]", td))
                        elif s.get("skipFallback") is True and routed_out == "proxy":
                            ai_pinned_remote.add(td)
                        else:
                            unverified_remote_tags.append((tag or f"dns[{idx}]", routed_out, td))
            unpinned = [d for d in AI_PROBE_SAMPLES if d not in ai_pinned_remote]
            if direct_dns_hits:
                emit(f"  DnsAudit: STATUS=LEAK direct_hits={len(direct_dns_hits)} sample={direct_dns_hits[:8]}")
                state["leaks"].append("dns_ai_routed_direct")
            elif unpinned or unverified_remote_tags:
                emit(f"  DnsAudit: STATUS=UNKNOWN verified_proxy_skipFallback={len(ai_pinned_remote)}/{len(AI_PROBE_SAMPLES)} unpinned={len(unpinned)} unverified_tag_routes={len(unverified_remote_tags)}")
                state["incomplete"].append("dns_ai_not_verified_proxy_routed")
            else:
                emit(f"  DnsAudit: STATUS=OK verified_proxy_skipFallback={len(ai_pinned_remote)}/{len(AI_PROBE_SAMPLES)} direct_hits=0")
    else:
        emit("  [INCOMPLETE] Proxy config.json not found.")
        state["incomplete"].append("proxy_config_missing")

    if not log_files:
        emit("  [INCOMPLETE] No access log files found.")
        state["incomplete"].append("access_log_missing")
        return

    since_str = since_dt.strftime("%Y/%m/%d %H:%M:%S")
    until_str = until_dt.strftime("%Y/%m/%d %H:%M:%S")
    ai_direct = Counter()
    ai_proxy = Counter()
    ai_fallback = Counter()
    ai_rejected = Counter()
    quic_blocked = 0
    quic_direct = 0
    ipv6_direct = 0
    window_total = 0
    unparsed_lines = 0
    scanned_files = 0

    for fp in log_files:
        # Skip files clearly last modified before the requested window
        try:
            mtime = datetime.datetime.fromtimestamp(os.path.getmtime(fp))
            if mtime < since_dt - datetime.timedelta(minutes=5):
                continue
            scanned_files += 1
            with open(fp, "r", encoding="utf-8-sig", errors="replace") as f:
                for raw in f:
                    line = raw.strip()
                    if not line:
                        continue
                    m = VACCESS_RE.match(line)
                    if not m:
                        if line[:4].isdigit():
                            unparsed_lines += 1
                        continue
                    ts = m.group("ts")
                    if not (since_str <= ts <= until_str):
                        continue
                    window_total += 1
                    action = m.group("action")
                    proto, raw_host, port, ok_target = parse_xray_target(m.group("target"))
                    if not ok_target:
                        unparsed_lines += 1
                        continue
                    host = classify_host(raw_host)
                    route = m.group("route") or ""

                    if proto == "udp" and port == "443":
                        if "-> block" in route or ">> block" in route:
                            quic_blocked += 1
                        elif action == "accepted" and ("-> direct" in route or ">> direct" in route):
                            quic_direct += 1
                    if host == "<PUBLIC_IPv6>" and action == "accepted" and ("-> direct" in route or ">> direct" in route):
                        ipv6_direct += 1

                    if is_ai_companion_host(host):
                        if action == "rejected":
                            ai_rejected[(host, port)] += 1
                        elif "-> direct" in route or ">> direct" in route:
                            ai_direct[(host, port, route)] += 1
                        elif "-> proxy" in route:
                            ai_proxy[(host, port)] += 1
                        elif ">> proxy" in route:
                            ai_fallback[(host, port)] += 1
        except OSError:
            state["incomplete"].append("access_log_read_error")

    emit(f"  AccessLog: scanned_files={scanned_files} window=[{since_str} .. {until_str}] matched_lines={window_total} unparsed_lines={unparsed_lines}")
    emit(f"  AI_Traffic: explicit_proxy={sum(ai_proxy.values())} fallback_proxy={sum(ai_fallback.values())} rejected={sum(ai_rejected.values())} DIRECT_LEAKS={sum(ai_direct.values())}")
    emit(f"  QUIC_UDP443: blocked={quic_blocked} direct={quic_direct} | PublicIPv6_direct={ipv6_direct}")
    if window_total == 0:
        state["incomplete"].append("access_log_zero_matched_lines_in_window")
    if unparsed_lines > 0:
        state["incomplete"].append(f"access_log_unparsed_lines:{unparsed_lines}")
    if ai_direct:
        state["leaks"].append("ai_direct_traffic_in_access_log")
        emit("  [ALERT] AI/Companion domains routed DIRECT:")
        for (h, p, r), v in ai_direct.most_common(20):
            emit(f"    {v:5d}  {h}:{p} [{r}]")
    if quic_direct > 0:
        state["leaks"].append("quic_udp443_direct")
    if ipv6_direct > 0:
        state["leaks"].append("public_ipv6_direct")
    if ai_fallback:
        emit("  [INFO] AI/Companion domains hit fallback proxy (consider pinning in explicit AI rule):")
        for (h, p), v in ai_fallback.most_common(15):
            emit(f"    {v:5d}  {h}:{p}")


def audit_claude_logs(claude_log_dir: str, since_dt: datetime.datetime, until_dt: datetime.datetime) -> None:
    emit("\n=== 3. Claude Desktop System Metadata Summary (Zero Raw Lines / Zero Chat Content) ===")
    candidates = []
    if claude_log_dir:
        candidates.append(claude_log_dir)
    else:
        candidates.extend([
            os.path.expandvars(r"%LOCALAPPDATA%\Claude\logs"),
            os.path.expandvars(r"%APPDATA%\Claude\logs"),
        ])

    main_log = None
    for d in candidates:
        p = os.path.join(d, "main.log")
        if os.path.isfile(p):
            main_log = p
            break

    if not main_log:
        emit("  ClaudeMainLog: not_found")
        return

    since_s = since_dt.strftime("%Y-%m-%d %H:%M:%S")
    until_s = until_dt.strftime("%Y-%m-%d %H:%M:%S")
    counters = Counter()
    patterns = [
        ("app_start", re.compile(r"Starting app\b")),
        ("app_quit", re.compile(r"beforeQuit: handler fired")),
        ("proxy_resolved_proxied", re.compile(r"\[bootPreconnect\] proxy for .* \(proxied\)")),
        ("proxy_resolved_direct", re.compile(r"\[bootPreconnect\] proxy for .* \(direct\)")),
        ("native_crash_upload_off_proxy", re.compile(r"Native crash upload off \(proxy\)")),
        ("ccd_system_proxy_resolved", re.compile(r"\[CCD\] Resolved system proxy")),
        ("mcp_zero_servers", re.compile(r"\[LocalMcpServerManager\] Closing all \(0 servers\)")),
        ("mcp_nonzero_servers", re.compile(r"\[LocalMcpServerManager\] Closing all \(([1-9]\d*) servers\)")),
        ("ssh_zero_sessions", re.compile(r"went over 0 SSH session record")),
        ("ssh_nonzero_sessions", re.compile(r"went over [1-9]\d* SSH session record")),
    ]

    with open(main_log, "r", encoding="utf-8-sig", errors="replace") as f:
        for raw in f:
            s = raw.strip()
            if len(s) < 19 or not (since_s <= s[:19] <= until_s):
                continue
            for key, pat in patterns:
                if pat.search(s):
                    counters[key] += 1

    emit(f"  ClaudeMainLog: present=True window=[{since_s} .. {until_s}]")
    emit(f"  EventCounts: {dict(counters) if counters else 'none_in_window'}")


def classify_proxy_env_value(raw_val) -> str:
    if raw_val is None:
        return "unset"
    s = str(raw_val).strip()
    if not s:
        return "unset"
    probe = s if "://" in s else ("http://" + s)
    try:
        u = urllib.parse.urlsplit(probe)
        host = (u.hostname or "").strip().lower()
        if not host:
            return "invalid"
        if host == "localhost":
            return "loopback"
        ip = ipaddress.ip_address(host)
        return "loopback" if ip.is_loopback else "non_loopback"
    except ValueError:
        return "non_loopback"
    except Exception:
        return "invalid"


def audit_claude_settings(settings_path: str, state: dict, strict_hardening: bool = False) -> None:
    emit("\n=== 4. Claude Code Client Privacy Settings Audit (Zero Secrets Printed) ===")
    target = settings_path or os.path.expandvars(r"%USERPROFILE%\.claude\settings.json")
    if not target or not os.path.isfile(target):
        emit("  ClaudeCodeSettings: not_found")
        return
    try:
        with open(target, "r", encoding="utf-8-sig", errors="replace") as f:
            cfg = json.load(f)
    except (OSError, json.JSONDecodeError):
        emit("  [INCOMPLETE] Failed to parse Claude Code settings.json.")
        state["incomplete"].append("claude_settings_parse_error")
        return
    if not isinstance(cfg, dict):
        emit("  [INCOMPLETE] Claude Code settings.json root is not a JSON object.")
        state["incomplete"].append("claude_settings_parse_error")
        return

    env_map = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    privacy_flags = (
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "DISABLE_TELEMETRY",
        "DISABLE_ERROR_REPORTING",
        "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
    )
    flag_status = {}
    missing_flags = []
    for key in privacy_flags:
        raw_v = env_map.get(key)
        enabled = str(raw_v).strip().lower() in ("1", "true", "yes") if raw_v is not None else False
        flag_status[key] = "ON" if enabled else "UNSET_OR_OFF"
        if not enabled:
            missing_flags.append(key)

    proxy_summary = {}
    non_loopback_proxies = []
    for pkey in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        cls = classify_proxy_env_value(env_map.get(pkey))
        proxy_summary[pkey] = cls
        if cls in ("non_loopback", "invalid"):
            non_loopback_proxies.append(f"{pkey}={cls}")

    emit(
        "  ClaudeCodeEnvPrivacy: "
        + " ".join(f"{k}={v}" for k, v in flag_status.items())
    )
    emit(
        "  ClaudeCodeEnvProxy: "
        + " ".join(f"{k}={v}" for k, v in proxy_summary.items())
    )
    if missing_flags:
        emit(
            f"  [ADVISORY] Recommended Claude Code privacy env flags missing/off: {', '.join(missing_flags)}"
        )
        if strict_hardening:
            state["leaks"].append("hardening_gap:claude_code_privacy_flags_missing")
    if non_loopback_proxies:
        emit(
            f"  [WARN] Claude Code proxy env points outside loopback: {', '.join(non_loopback_proxies)}"
        )
        if strict_hardening:
            state["leaks"].append("hardening_gap:claude_code_non_loopback_proxy")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only, privacy-scrubbed leak auditor for Windows AI clients behind a local proxy."
    )
    parser.add_argument("--v2rayn-dir", default="", help="Path to v2rayN directory containing binConfigs/ and guiLogs/.")
    parser.add_argument("--config-path", default="", help="Explicit path to generated Xray config.json (overrides --v2rayn-dir auto-detect).")
    parser.add_argument("--access-log", default="", help="Explicit path to Xray access log file (overrides auto-detect).")
    parser.add_argument("--claude-log-dir", default="", help="Optional override path for Claude Desktop logs directory.")
    parser.add_argument("--claude-settings", default="", help="Optional override path for Claude Code settings.json.")
    parser.add_argument("--npm-global-dir", default="", help="Optional explicit physical path for global npm root containing node_modules.")
    parser.add_argument("--rule-prefix", default="AiProxyGuard", help="Managed Windows Firewall rule group/prefix (default: AiProxyGuard).")
    parser.add_argument("--strict-hardening", action="store_true", help="Treat host/browser/CLI hardening gaps (SMHNR, WebRTC policy, Claude Code privacy flags) as exit code 2.")
    parser.add_argument("--skip-windows-runtime", action="store_true", help="Skip live Windows PowerShell queries (useful for offline log/config fixture tests).")
    parser.add_argument("--window-minutes", type=int, default=60, help="Lookback window in minutes (default: 60).")
    parser.add_argument("--since", default="", help="Explicit window start 'YYYY-MM-DD HH:MM:SS' (overrides --window-minutes).")
    parser.add_argument("--until", default="", help="Explicit window end 'YYYY-MM-DD HH:MM:SS' (default: now).")
    args = parser.parse_args()

    now = datetime.datetime.now()
    until_dt = datetime.datetime.strptime(args.until, "%Y-%m-%d %H:%M:%S") if args.until else now
    if args.since:
        since_dt = datetime.datetime.strptime(args.since, "%Y-%m-%d %H:%M:%S")
    else:
        since_dt = until_dt - datetime.timedelta(minutes=max(1, args.window_minutes))

    state = {"leaks": [], "incomplete": []}

    if not args.skip_windows_runtime:
        audit_windows_runtime(
            args.rule_prefix,
            state,
            npm_global_dir=args.npm_global_dir,
            strict_hardening=args.strict_hardening,
        )
    if args.v2rayn_dir or args.config_path or args.access_log:
        audit_proxy_config_and_logs(args.v2rayn_dir, args.config_path, args.access_log, since_dt, until_dt, state)
    else:
        emit("\n=== 2. Proxy Config (Xray) & Access Log Audit ===")
        emit("  (skipped: pass --v2rayn-dir or --config-path/--access-log to audit proxy routing and logs)")
    audit_claude_logs(args.claude_log_dir, since_dt, until_dt)
    if args.claude_settings or not args.skip_windows_runtime:
        audit_claude_settings(args.claude_settings, state, strict_hardening=args.strict_hardening)

    emit("\n=== VERDICT ===")
    if state["leaks"]:
        emit(f"  RESULT=LEAK_DETECTED leaks={state['leaks']} incomplete={state['incomplete']}")
        return 2
    if state["incomplete"]:
        emit(f"  RESULT=EVIDENCE_INCOMPLETE incomplete={state['incomplete']}")
        return 3
    emit("  RESULT=CLEAN (0 leaks detected, all checked evidence complete)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
