[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root       = Split-Path -Path $PSScriptRoot -Parent
$syncScript = Join-Path $root 'scripts\sync-ai-firewall-lock.ps1'
$instScript = Join-Path $root 'scripts\install-firewall-autosync.ps1'
$auditPy    = Join-Path $root 'scripts\audit-proxy-leak.py'
$skillMd    = Join-Path $root 'SKILL.md'
$failed     = 0

function Pass([string]$Msg) { Write-Host "[PASS] $Msg" -ForegroundColor Green }
function Fail([string]$Msg) { Write-Host "[FAIL] $Msg" -ForegroundColor Red; $script:failed++ }

Write-Host "=== Running windows-ai-proxy-guard verification suite ===" -ForegroundColor Cyan

# 0. Verify no stray __pycache__ or .pyc artifacts exist in repository
$pycItems = @(Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq '__pycache__' -or $_.Extension -ieq '.pyc' })
if ($pycItems.Count -eq 0) {
    Pass 'No __pycache__ or .pyc artifacts present'
} else {
    Fail "Found $($pycItems.Count) stray bytecode artifact(s); remove before publishing"
}

# 1. PowerShell AST & Pure-ASCII checks
foreach ($f in @($syncScript, $instScript, $PSCommandPath)) {
    $tokens = $null; $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$errs)
    $nonAscii = @([System.IO.File]::ReadAllBytes($f) | Where-Object { $_ -gt 127 }).Count
    if ($errs.Count -eq 0 -and $nonAscii -eq 0) {
        Pass "PS AST & ASCII clean: $(Split-Path -Leaf $f)"
    } else {
        Fail "PS check failed on $(Split-Path -Leaf $f): errors=$($errs.Count) nonAscii=$nonAscii"
    }
}

# 2. Python in-memory AST syntax check (uses -B so NO .pyc is ever written to disk)
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) {
    Fail 'Python 3.8+ is required on PATH to verify scripts/audit-proxy-leak.py'
} else {
    $astOut = & python -B -c "import ast, sys; ast.parse(open(sys.argv[1], encoding='utf-8').read())" $auditPy 2>&1
    if ($LASTEXITCODE -eq 0) {
        Pass 'Python in-memory AST parse clean (0 .pyc written): audit-proxy-leak.py'
    } else {
        Fail "Python AST parse failed: $($astOut -join ' ')"
    }
}

# 3. JSON template schema checks
foreach ($jf in @(
    (Join-Path $root 'references\v2rayn-v5-routing-template.json'),
    (Join-Path $root 'references\targets.example.json')
)) {
    try {
        $obj = Get-Content -LiteralPath $jf -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        if ($jf -like '*v2rayn-v5-routing-template.json') {
            if ($null -eq $obj.dns -or $null -eq $obj.dns.servers -or $null -eq $obj.routing -or $null -eq $obj.routing.rules) {
                throw 'Template missing dns.servers or routing.rules'
            }
        }
        Pass "Valid JSON structure: $(Split-Path -Leaf $jf)"
    } catch {
        Fail "Invalid JSON $(Split-Path -Leaf $jf): $($_.Exception.Message)"
    }
}

# 4. SKILL.md YAML frontmatter compliance (field-order independent, matches folder name, <=1024 chars)
$skillRaw = Get-Content -LiteralPath $skillMd -Raw -Encoding UTF8
$dirName  = Split-Path -Leaf $root
if ($skillRaw -match '(?s)^---\r?\n(.+?)\r?\n---') {
    $fmLines = $Matches[1] -split '\r?\n'
    $fmMap = @{}
    foreach ($fl in $fmLines) {
        if ($fl -match '^([A-Za-z0-9_-]+):\s*(.+)$') {
            $fmMap[$Matches[1].Trim()] = $Matches[2].Trim()
        }
    }
    $sName = [string]$fmMap['name']
    $sDesc = [string]$fmMap['description']
    $nameOk = ($sName -match '^[a-z0-9-]+$' -and $sName -eq $dirName)
    $descOk = ($sDesc.Length -gt 20 -and $sDesc.Length -le 1024)
    if ($nameOk -and $descOk) {
        Pass "SKILL.md frontmatter valid (name=$sName matches dir, desc_len=$($sDesc.Length))"
    } else {
        Fail "SKILL.md frontmatter invalid (name=$sName dir=$dirName desc_len=$($sDesc.Length))"
    }
} else {
    Fail 'SKILL.md missing YAML frontmatter block'
}

# 5. Open-source privacy scan across ALL repo files (including this test script; never echoes matched value)
$allFiles = @(Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.FullName -notlike '*\__pycache__\*' })
$privacyHits = New-Object System.Collections.Generic.List[string]
$forbiddenPatterns = @(
    @{ Name = 'HardcodedUsersPath'; Regex = 'C:\\Users\\(?!<|Example|YourUser|\$|\[)[A-Za-z0-9._-]+' },
    @{ Name = 'EmailAddress';       Regex = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' },
    @{ Name = 'AccountUuid';        Regex = '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b' },
    @{ Name = 'PrivateKeyHeader';   Regex = 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' },
    @{ Name = 'ProviderToken';      Regex = '\b(sk-ant-|sk-proj-|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b' }
)
$allowedIps = @(
    '0.0.0.0', '1.1.1.1', '9.255.255.255', '11.0.0.0', '100.63.255.255', '100.64.0.0', '100.128.0.0',
    '126.255.255.255', '127.0.0.0', '127.0.0.1', '128.0.0.0', '172.15.255.255', '172.32.0.0',
    '192.167.255.255', '192.169.0.0', '223.5.5.5', '255.255.255.255', '0.6.4.31'
)
foreach ($af in $allFiles) {
    $lines = [System.IO.File]::ReadAllLines($af.FullName, [System.Text.Encoding]::UTF8)
    for ($ln = 0; $ln -lt $lines.Count; $ln++) {
        $line = $lines[$ln]
        foreach ($fp in $forbiddenPatterns) {
            if ($af.FullName -eq $PSCommandPath -and $line -match 'Regex\s*=') { continue }
            if ($line -match $fp.Regex) {
                $privacyHits.Add("$($af.Name):L$($ln+1):$($fp.Name)")
            }
        }
        foreach ($im in [regex]::Matches($line, '\b(?:\d{1,3}\.){3}\d{1,3}\b')) {
            $v = $im.Value
            $octs = $v.Split('.') | ForEach-Object { [int]$_ }
            if (($octs | Where-Object { $_ -gt 255 }).Count -gt 0) { continue }
            if ($allowedIps -contains $v) { continue }
            $privacyHits.Add("$($af.Name):L$($ln+1):UnexpectedIPv4")
        }
        foreach ($v6 in [regex]::Matches($line, '(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}(?![A-Za-z0-9:])')) {
            $tok = $v6.Value.ToLowerInvariant()
            if ($tok -eq 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' -or $tok -eq '2001:db8::1' -or $tok -eq '2606:4700:4700::1111') { continue }
            $privacyHits.Add("$($af.Name):L$($ln+1):UnexpectedIPv6")
        }
    }
}
if ($privacyHits.Count -eq 0) {
    Pass "Privacy scan clean across $($allFiles.Count) files (0 leaks)"
} else {
    Fail ("Privacy scan found $($privacyHits.Count) hit(s): " + ($privacyHits -join ', '))
}

# 6. Dual-engine PowerShell 5.1 (+ PowerShell 7 if installed) CLI DryRun + EventTrigger XSD order verification
$engines = New-Object System.Collections.Generic.List[hashtable]
$ps51 = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
if (Test-Path -LiteralPath $ps51) { $engines.Add(@{ Name = 'PS5.1'; Exe = $ps51 }) }
$pwsh7 = Get-Command pwsh -ErrorAction SilentlyContinue
if ($pwsh7) {
    $engines.Add(@{ Name = 'PS7'; Exe = $pwsh7.Source })
} elseif (Test-Path -LiteralPath 'C:\Program Files\PowerShell\7\pwsh.exe' -PathType Leaf) {
    $engines.Add(@{ Name = 'PS7'; Exe = 'C:\Program Files\PowerShell\7\pwsh.exe' })
} else {
    Write-Host '[WARN] PowerShell 7 (pwsh) not installed; testing Windows PowerShell 5.1 only.' -ForegroundColor Yellow
}

$exampleTargets = Join-Path $root 'references\targets.example.json'
foreach ($eng in $engines) {
    $syncOut = (& $eng.Exe -NoProfile -ExecutionPolicy Bypass -File $syncScript -OnlyIfChanged -DryRun -TargetsJson $exampleTargets 2>&1 | Out-String)
    if ($LASTEXITCODE -eq 0 -and $syncOut -match 'PRECHECK_OK=True' -and $syncOut -match 'DiscoveryErrors=0') {
        Pass "$($eng.Name): sync-ai-firewall-lock.ps1 -OnlyIfChanged -DryRun passed"
    } else {
        Fail "$($eng.Name): sync DryRun failed (rc=$LASTEXITCODE)"
    }

    $instDry = (& $eng.Exe -NoProfile -ExecutionPolicy Bypass -File $instScript -DryRun -TargetsJson $exampleTargets 2>&1 | Out-String)
    if ($LASTEXITCODE -eq 0 -and $instDry -match 'DRY_RUN_INSTALL_XML_WELLFORMED=True' -and $instDry -match 'DEPLOY_TARGETS=') {
        Pass "$($eng.Name): install-firewall-autosync.ps1 -DryRun passed"
    } else {
        Fail "$($eng.Name): install DryRun failed (rc=$LASTEXITCODE)"
    }

    $unDry = (& $eng.Exe -NoProfile -ExecutionPolicy Bypass -File $instScript -Uninstall -DryRun 2>&1 | Out-String)
    if ($LASTEXITCODE -eq 0 -and $unDry -match 'DRY-RUN UNINSTALL:') {
        Pass "$($eng.Name): install-firewall-autosync.ps1 -Uninstall -DryRun passed"
    } else {
        Fail "$($eng.Name): uninstall DryRun failed (rc=$LASTEXITCODE)"
    }
}

# 7. Verify Task Scheduler 1.2 EventTrigger XSD element order (<Subscription> BEFORE <Delay>)
$instSrc = Get-Content -LiteralPath $instScript -Raw -Encoding UTF8
if ($instSrc -match '(?s)<EventTrigger>\s*<Enabled>true</Enabled>\s*<Subscription>.*?</Subscription>\s*<Delay>PT10S</Delay>\s*</EventTrigger>') {
    Pass 'Task Scheduler 1.2 XSD sequence verified (<Subscription> before <Delay>)'
} else {
    Fail 'EventTrigger XML violates Task Scheduler 1.2 XSD (<Subscription> must precede <Delay>)'
}

# 8. Strict negative validation tests (assert specific expected error patterns)
$tmpBadJson1 = Join-Path $env:TEMP ('aiproxyguard-badbool-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.json')
$tmpBadJson2 = Join-Path $env:TEMP ('aiproxyguard-badtrav-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.json')
$tmpBadJson3 = Join-Path $env:TEMP ('aiproxyguard-badarr-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.json')
$tmpJuncBase = Join-Path $env:TEMP ('aiproxyguard-juncneg-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$tmpJuncLink = Join-Path $tmpJuncBase 'npm_link'
$tmpJuncReal = Join-Path $tmpJuncBase 'npm_real'
try {
    New-Item -ItemType Directory -Path $tmpJuncReal -Force | Out-Null
    & cmd.exe /c mklink /J "`"$tmpJuncLink`"" "`"$tmpJuncReal`"" 2>&1 | Out-Null
    '{"targets":[{"kind":"static","name":"BadBool","path":"C:\\Windows\\notepad.exe","optional":"false"}]}' | Set-Content -LiteralPath $tmpBadJson1 -Encoding UTF8
    '{"targets":[{"kind":"junction-binary","name":"BadTrav","junctionDir":"C:\\Program Files","relativeExe":"..\\Windows\\notepad.exe"}]}' | Set-Content -LiteralPath $tmpBadJson2 -Encoding UTF8
    '{"targets":{"kind":"static","name":"NotArray","path":"C:\\Windows\\notepad.exe"}}' | Set-Content -LiteralPath $tmpBadJson3 -Encoding UTF8

    $negCases = @(
        @{ Name = 'Status+Uninstall';      Args = @{ Status = $true; Uninstall = $true };               Expect = 'cannot be combined' },
        @{ Name = 'Status+DryRun';         Args = @{ Status = $true; DryRun = $true };                  Expect = 'cannot be combined' },
        @{ Name = 'BadTaskName';           Args = @{ TaskName = 'bad&name'; DryRun = $true };           Expect = 'Invalid TaskName' },
        @{ Name = 'BadRulePrefix';         Args = @{ RulePrefix = 'bad[0]'; DryRun = $true };           Expect = 'Invalid RulePrefix' },
        @{ Name = 'UserDirDeployDir';      Args = @{ DeployDir = "$env:TEMP\Guard"; DryRun = $true };   Expect = 'dedicated subdirectory under' },
        @{ Name = 'NestedDeployDir';       Args = @{ DeployDir = "$env:ProgramData\A\B"; DryRun = $true }; Expect = 'single dedicated child' },
        @{ Name = 'DriveRootUserHome';     Args = @{ UserHome = 'C:\'; DryRun = $true };                Expect = 'cannot be a drive root' },
        @{ Name = 'DriveRootNpmGlobalDir'; Args = @{ NpmGlobalDir = 'C:\'; DryRun = $true };            Expect = 'cannot be a drive root' },
        @{ Name = 'MissingNpmGlobalDir';   Args = @{ NpmGlobalDir = 'C:\NoSuchNpmDir_9999'; DryRun = $true }; Expect = 'does not exist' },
        @{ Name = 'UncNpmGlobalDir';       Args = @{ NpmGlobalDir = '\\server\share\npm'; DryRun = $true };   Expect = 'Invalid NpmGlobalDir' },
        @{ Name = 'JunctionNpmGlobalDir';  Args = @{ NpmGlobalDir = $tmpJuncLink; DryRun = $true };     Expect = 'Refusing reparse point in NpmGlobalDir' },
        @{ Name = 'MissingTargetsJson';    Args = @{ TargetsJson = 'C:\NoSuchFile_9999.json'; DryRun = $true }; Expect = 'TargetsJson file not found' },
        @{ Name = 'StringBoolTargets';     Args = @{ TargetsJson = $tmpBadJson1; DryRun = $true };      Expect = 'JSON boolean' },
        @{ Name = 'TraversalTargets';      Args = @{ TargetsJson = $tmpBadJson2; DryRun = $true };      Expect = 'Invalid relativeExe' },
        @{ Name = 'SingleObjTargets';      Args = @{ TargetsJson = $tmpBadJson3; DryRun = $true };      Expect = 'JSON array property' }
    )
    $negPassed = 0
    foreach ($nc in $negCases) {
        $matched = $false
        try {
            $sp = $nc.Args
            & $instScript @sp | Out-Null
        } catch {
            if ($_.Exception.Message -match $nc.Expect) {
                $matched = $true
            } else {
                Fail "Negative test '$($nc.Name)' threw unexpected error: $($_.Exception.Message)"
            }
        }
        if ($matched) { $negPassed++ } else { Fail "Negative test did not reject with '$($nc.Expect)': $($nc.Name)" }
    }
    if ($negPassed -eq $negCases.Count) {
        Pass "Negative validation rejected $negPassed/$($negCases.Count) invalid inputs with exact error checks"
    }
} finally {
    if (Test-Path -LiteralPath $tmpJuncLink) { & cmd.exe /c rmdir "`"$tmpJuncLink`"" 2>&1 | Out-Null }
    Remove-Item -LiteralPath $tmpBadJson1, $tmpBadJson2, $tmpBadJson3, $tmpJuncBase -Recurse -Force -ErrorAction SilentlyContinue
}

# 8b. Embedded claude-code & global npm Claude Agent SDK discovery + reparse-point rejection tests
$fakeRoot    = Join-Path $env:TEMP ('aiproxyguard-fakehome-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$fakeHome    = Join-Path $fakeRoot 'home'
$fakeNpmPhys = Join-Path $fakeRoot 'moved-npm'
$fakeJuncTgt = Join-Path $fakeRoot 'junc-target'
$evilJunc    = Join-Path $fakeHome 'AppData\Local\Claude-Data\claude_evil'
try {
    $embDir  = Join-Path $fakeHome 'AppData\Local\Claude-Data\claude_testpkg\claude-code\2.1.999\abcd1234ef56'
    $npmDir1 = Join-Path $fakeHome 'AppData\Roaming\npm\node_modules\@anthropic-ai\claude-agent-sdk-win32-x64'
    $npmDir2 = Join-Path $fakeHome 'AppData\Roaming\npm\node_modules\@scope\tool\node_modules\@anthropic-ai\claude-agent-sdk-win32-x64'
    $npmDir3 = Join-Path $fakeNpmPhys 'node_modules\@anthropic-ai\claude-agent-sdk-win32-x64'
    foreach ($d in @($embDir, $npmDir1, $npmDir2, $npmDir3, $fakeJuncTgt)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
    foreach ($f in @((Join-Path $embDir 'claude.exe'), (Join-Path $npmDir1 'claude.exe'), (Join-Path $npmDir2 'claude.exe'), (Join-Path $npmDir3 'claude.exe'))) {
        [System.IO.File]::WriteAllBytes($f, [byte[]]@())
    }

    $discOut = (& $ps51 -NoProfile -ExecutionPolicy Bypass -File $syncScript -UserHome $fakeHome -SkipClaudeDesktop -SkipClaudeCli -OnlyIfChanged -DryRun 2>&1 | Out-String)
    if ($LASTEXITCODE -eq 0 -and $discOut -match 'ActiveTargets=3' -and $discOut -match 'DiscoveryErrors=0' -and $discOut -match 'Claude Desktop embedded Code' -and $discOut -match 'Claude npm SDK') {
        Pass 'Embedded claude-code + direct/nested npm Claude Agent SDK discovery passed (3 targets, 0 errors)'
    } else {
        Fail "Embedded/npm SDK discovery test failed (rc=$LASTEXITCODE): $discOut"
    }

    $npmPhysOut = (& $ps51 -NoProfile -ExecutionPolicy Bypass -File $syncScript -UserHome $fakeHome -NpmGlobalDir $fakeNpmPhys -SkipClaudeDesktop -SkipClaudeCli -SkipClaudeEmbeddedCode -OnlyIfChanged -DryRun 2>&1 | Out-String)
    if ($LASTEXITCODE -eq 0 -and $npmPhysOut -match 'ActiveTargets=1' -and $npmPhysOut -match 'DiscoveryErrors=0' -and $npmPhysOut -match 'Claude npm SDK') {
        Pass 'Explicit -NpmGlobalDir physical path discovery passed (1 target, 0 errors)'
    } else {
        Fail "Explicit -NpmGlobalDir test failed (rc=$LASTEXITCODE): $npmPhysOut"
    }

    & cmd.exe /c mklink /J "`"$evilJunc`"" "`"$fakeJuncTgt`"" 2>&1 | Out-Null
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $rpOut = (& $ps51 -NoProfile -ExecutionPolicy Bypass -File $syncScript -UserHome $fakeHome -SkipClaudeDesktop -SkipClaudeCli -SkipClaudeNpmSdk -OnlyIfChanged -DryRun 2>&1 | Out-String)
        $rpRc  = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($rpRc -ne 0 -and $rpOut -match 'Refusing reparse point' -and $rpOut -match 'DiscoveryErrors=1') {
        Pass 'Reparse point inside Claude-Data strictly rejected (DiscoveryErrors=1)'
    } else {
        Fail "Claude-Data reparse point rejection test failed (rc=$rpRc): $rpOut"
    }
} finally {
    if (Test-Path -LiteralPath $evilJunc) { & cmd.exe /c rmdir "`"$evilJunc`"" 2>&1 | Out-Null }
    Remove-Item -LiteralPath $fakeRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# 9. Audit script behavioral tests (offline fixture: leak detection rc=2, scrubbing IPv6/query/UUID, clean rc=0)
if ($pyCmd) {
    $fixDir = Join-Path $env:TEMP ('aiproxyguard-auditfix-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    try {
        New-Item -ItemType Directory -Path $fixDir -Force | Out-Null
        $cleanCfg = Join-Path $fixDir 'config.json'
        $leakLog  = Join-Path $fixDir 'Vaccess_test.log'
        $cleanLog = Join-Path $fixDir 'Vaccess_clean.log'

        Copy-Item -LiteralPath (Join-Path $root 'references\v2rayn-v5-routing-template.json') -Destination $cleanCfg -Force
        @(
            '2026/12/07 20:40:00.100000 from 127.0.0.1:50000 accepted //accounts.google.com:443 [socks -> direct]',
            '2026/12/07 20:40:05.100000 from 127.0.0.1:50001 accepted tcp:[2606:4700:4700::1111]:443 [tun -> direct]'
        ) | Set-Content -LiteralPath $leakLog -Encoding UTF8

        @(
            '2026/12/07 20:40:00.100000 from 127.0.0.1:50000 accepted //claude.ai:443 [socks -> proxy]',
            '2026/12/07 20:40:01.100000 from 127.0.0.1:50001 accepted //accounts.google.com:443 [socks -> proxy]',
            '2026/12/07 20:40:02.100000 from 127.0.0.1:50002 accepted udp:1.1.1.1:443 [tun -> block]'
        ) | Set-Content -LiteralPath $cleanLog -Encoding UTF8

        $leakOut = (& python -B $auditPy --skip-windows-runtime --config-path $cleanCfg --access-log $leakLog --claude-log-dir $fixDir --since '2026-12-07 20:39:00' --until '2026-12-07 20:45:00' 2>&1 | Out-String)
        $leakRc  = $LASTEXITCODE
        if ($leakRc -eq 2 -and $leakOut -match 'RESULT=LEAK_DETECTED' -and $leakOut -match 'accounts\.google\.com' -and $leakOut -match 'PublicIPv6_direct=1' -and $leakOut -notmatch '2606:4700:4700::1111') {
            Pass 'audit-proxy-leak.py detected accounts.google.com direct leak + IPv6 direct (rc=2) with IPv6 scrubbed'
        } else {
            Fail "audit-proxy-leak.py leak fixture failed (rc=$leakRc): $leakOut"
        }

        $cleanOut = (& python -B $auditPy --skip-windows-runtime --config-path $cleanCfg --access-log $cleanLog --claude-log-dir $fixDir --since '2026-12-07 20:39:00' --until '2026-12-07 20:45:00' 2>&1 | Out-String)
        $cleanRc  = $LASTEXITCODE
        if ($cleanRc -eq 0 -and $cleanOut -match 'RESULT=CLEAN' -and $cleanOut -match 'DnsAudit: STATUS=OK') {
            Pass 'audit-proxy-leak.py verified clean template + clean log fixture (rc=0, DNS verified proxy-routed)'
        } else {
            Fail "audit-proxy-leak.py clean fixture failed (rc=$cleanRc): $cleanOut"
        }

        # Verify DNS tag routed to direct triggers LEAK (rc=2) and malformed JSON returns rc=3 without traceback
        $badDnsCfg = Join-Path $fixDir 'bad_dns_config.json'
        $badDnsObj = Get-Content -LiteralPath $cleanCfg -Raw -Encoding UTF8 | ConvertFrom-Json
        $badDnsObj.routing.rules[0].outboundTag = 'direct'
        $badDnsObj | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $badDnsCfg -Encoding UTF8
        $badDnsOut = (& python -B $auditPy --skip-windows-runtime --config-path $badDnsCfg --access-log $cleanLog --claude-log-dir $fixDir --since '2026-12-07 20:39:00' --until '2026-12-07 20:45:00' 2>&1 | Out-String)
        if ($LASTEXITCODE -eq 2 -and $badDnsOut -match 'DnsAudit: STATUS=LEAK') {
            Pass 'audit-proxy-leak.py detected remote-ai-dns tag routed to direct (rc=2)'
        } else {
            Fail "audit-proxy-leak.py bad DNS routing test failed (rc=$LASTEXITCODE): $badDnsOut"
        }

        $corruptCfg = Join-Path $fixDir 'corrupt.json'
        '{ not valid json' | Set-Content -LiteralPath $corruptCfg -Encoding UTF8
        $corruptOut = (& python -B $auditPy --skip-windows-runtime --config-path $corruptCfg --access-log $cleanLog --claude-log-dir $fixDir --since '2026-12-07 20:39:00' --until '2026-12-07 20:45:00' 2>&1 | Out-String)
        if ($LASTEXITCODE -eq 3 -and $corruptOut -match 'RESULT=EVIDENCE_INCOMPLETE' -and $corruptOut -notmatch 'Traceback') {
            Pass 'audit-proxy-leak.py handled corrupt config JSON cleanly (rc=3, no traceback)'
        } else {
            Fail "audit-proxy-leak.py corrupt JSON test failed (rc=$LASTEXITCODE): $corruptOut"
        }

        # Verify Claude Code settings.json audit, secret scrubbing, and --strict-hardening
        $weakSettings = Join-Path $fixDir 'settings_weak.json'
        $hardSettings = Join-Path $fixDir 'settings_hardened.json'
        $dummySecret  = 'DUMMY_SECRET_TOKEN_98765'
        @{
            env = @{
                DISABLE_TELEMETRY = '1'
                HTTP_PROXY        = 'http://demo_user:demo_pass@127.0.0.1:10808'
                CUSTOM_TOKEN      = $dummySecret
            }
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $weakSettings -Encoding UTF8
        @{
            env = @{
                CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'
                DISABLE_TELEMETRY                        = '1'
                DISABLE_ERROR_REPORTING                  = '1'
                CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY      = '1'
                HTTP_PROXY                               = 'http://127.0.0.1:10808'
                HTTPS_PROXY                              = 'http://127.0.0.1:10808'
            }
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $hardSettings -Encoding UTF8

        $weakOut = (& python -B $auditPy --skip-windows-runtime --config-path $cleanCfg --access-log $cleanLog --claude-log-dir $fixDir --claude-settings $weakSettings --since '2026-12-07 20:39:00' --until '2026-12-07 20:45:00' 2>&1 | Out-String)
        if ($LASTEXITCODE -eq 0 -and $weakOut -match 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=UNSET_OR_OFF' -and $weakOut -match 'HTTP_PROXY=loopback' -and $weakOut -notmatch 'demo_user' -and $weakOut -notmatch 'demo_pass' -and $weakOut -notmatch $dummySecret) {
            Pass 'audit-proxy-leak.py audited Claude settings with advisory (rc=0) and zero secret/credential leak'
        } else {
            Fail "audit-proxy-leak.py weak settings test failed (rc=$LASTEXITCODE): $weakOut"
        }

        $strictFailOut = (& python -B $auditPy --skip-windows-runtime --strict-hardening --config-path $cleanCfg --access-log $cleanLog --claude-log-dir $fixDir --claude-settings $weakSettings --since '2026-12-07 20:39:00' --until '2026-12-07 20:45:00' 2>&1 | Out-String)
        if ($LASTEXITCODE -eq 2 -and $strictFailOut -match 'hardening_gap:claude_code_privacy_flags_missing') {
            Pass 'audit-proxy-leak.py --strict-hardening flagged missing Claude privacy flags (rc=2)'
        } else {
            Fail "audit-proxy-leak.py strict weak settings test failed (rc=$LASTEXITCODE): $strictFailOut"
        }

        $strictOkOut = (& python -B $auditPy --skip-windows-runtime --strict-hardening --config-path $cleanCfg --access-log $cleanLog --claude-log-dir $fixDir --claude-settings $hardSettings --since '2026-12-07 20:39:00' --until '2026-12-07 20:45:00' 2>&1 | Out-String)
        if ($LASTEXITCODE -eq 0 -and $strictOkOut -match 'RESULT=CLEAN' -and $strictOkOut -match 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=ON') {
            Pass 'audit-proxy-leak.py --strict-hardening passed fully hardened Claude settings (rc=0)'
        } else {
            Fail "audit-proxy-leak.py strict hardened settings test failed (rc=$LASTEXITCODE): $strictOkOut"
        }

        $liveOut = (& python -B $auditPy --rule-prefix AiProxyGuard 2>&1 | Out-String)
        $liveRc  = $LASTEXITCODE
        if (($liveRc -eq 0 -or $liveRc -eq 3) -and $liveOut -match 'RunningProxyProcesses:' -and $liveOut -match 'ExtraClaudeBinaries:' -and $liveOut -match 'WindowsSMHNR:' -and $liveOut -match 'BrowserWebRTC\(Edge\):' -and $liveOut -match 'SystemTimeZone:') {
            Pass "audit-proxy-leak.py live Windows runtime query succeeded with new hardening checks (rc=$liveRc)"
        } else {
            Fail "audit-proxy-leak.py live query failed (rc=$liveRc): $liveOut"
        }
    } finally {
        Remove-Item -LiteralPath $fixDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Re-assert zero .pyc files were created during the test run
$pycAfter = @(Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq '__pycache__' -or $_.Extension -ieq '.pyc' })
if ($pycAfter.Count -eq 0) {
    Pass 'Post-test check: zero __pycache__ / .pyc created'
} else {
    Fail "Test run generated $($pycAfter.Count) .pyc artifact(s)"
}

Write-Host "=== RESULT: FAILED=$failed ===" -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })
if ($failed -gt 0) { exit 1 }
