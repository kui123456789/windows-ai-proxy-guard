[CmdletBinding()]
param(
    [string]$UserHome = $env:USERPROFILE,
    [string]$RulePrefix = 'AiProxyGuard',
    [string]$TargetsJson = '',
    [string]$NpmGlobalDir = '',
    [switch]$SkipClaudeDesktop,
    [switch]$SkipClaudeCli,
    [switch]$SkipClaudeEmbeddedCode,
    [switch]$SkipClaudeNpmSdk,
    [switch]$RequireClaudeCli,
    [switch]$AllowLanForClaudeSsh,
    [switch]$DisableCoworkService,
    [switch]$OnlyIfChanged,
    [switch]$AllowMissing,
    [string]$LogFile = '',
    [ValidateRange(0, 10000)]
    [int]$MaxLogLines = 200,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

# Pure-ASCII Windows PowerShell 5.1+ / 7+ fail-closed firewall lock synchronizer.
# Enforces outbound Windows Firewall rules grouped under -Group $RulePrefix with stable
# path-derived rule Name IDs ("$RulePrefix-<hash12>") so coexisting MSIX/Store versions
# never momentarily lose protection during upgrades:
# - Creates/updates ALL active target rules BEFORE removing any stale rules.
# - Checks full filter fidelity (Profile, Protocol, LocalPort, RemotePort, LocalAddress,
#   RemoteAddress, Service, InterfaceType, InterfaceAlias, Package, Owner, LocalUser,
#   RemoteUser) plus active firewall profile / LocalFirewallRules enforcement status.
# - Shares a single Test-RuleAligned check between -OnlyIfChanged NOOP and post-write VERIFY.
# - Uses cross-session mutexes for both firewall mutation and atomic log rotation (fails on timeout).

function Assert-ValidRulePrefix {
    param([string]$Prefix)
    if ($Prefix -notmatch '^[A-Za-z0-9._-]{1,40}$') {
        throw "Invalid RulePrefix '$Prefix'. Allowed: 1-40 chars matching [A-Za-z0-9._-]."
    }
}

function Assert-ValidUserHome {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw 'UserHome cannot be empty.'
    }
    if ($Path -match '["<>|\*\?\x00-\x1f]') {
        throw "UserHome contains disallowed characters: $Path"
    }
    if ($Path -notmatch '^[A-Za-z]:\\') {
        throw "UserHome must be a local absolute drive path: $Path"
    }
    $norm = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($norm -match '^[A-Za-z]:$') {
        throw "UserHome cannot be a drive root: $Path"
    }
    if (-not (Test-Path -LiteralPath $norm -PathType Container)) {
        throw "UserHome directory does not exist: $norm"
    }
    return $norm
}

function Assert-ValidLabel {
    param([string]$Value, [string]$FieldName)
    # Reject wildcards including PowerShell character classes '[' and ']'
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value.Length -gt 80 -or $Value -match '[\*\?\[\]<>|"\x00-\x1f]') {
        throw "Invalid $FieldName '$Value'. Must be 1-80 chars without wildcards, brackets, quotes, or control chars."
    }
}

function Assert-LocalAbsolutePath {
    param([string]$Path, [string]$FieldName)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '["<>|\*\?\x00-\x1f]') {
        throw "Invalid $FieldName '$Path'."
    }
    if ($Path.StartsWith('\\') -or $Path -notmatch '^[A-Za-z]:\\') {
        throw "$FieldName must be a local absolute drive path (UNC/relative disallowed): '$Path'."
    }
    if ($Path -match '(^|\\)\.\.(\\|$)') {
        throw "$FieldName cannot contain parent traversal '..': '$Path'."
    }
    return [System.IO.Path]::GetFullPath($Path)
}

function Assert-ChildUnderBase {
    param([string]$BaseDir, [string]$RelativePath, [string]$FieldName)
    if ([string]::IsNullOrWhiteSpace($RelativePath) -or [System.IO.Path]::IsPathRooted($RelativePath)) {
        throw "$FieldName must be a non-empty relative path: '$RelativePath'."
    }
    if ($RelativePath -match '["<>|\*\?\x00-\x1f]' -or $RelativePath -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "$FieldName contains disallowed characters or traversal: '$RelativePath'."
    }
    $baseFull = [System.IO.Path]::GetFullPath($BaseDir).TrimEnd('\') + '\'
    $combined = [System.IO.Path]::GetFullPath((Join-Path $BaseDir $RelativePath))
    if (-not $combined.StartsWith($baseFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "$FieldName escapes base directory: '$RelativePath' -> '$combined'."
    }
    # Reject intermediate or leaf reparse points beneath BaseDir so symlinks/junctions cannot redirect outside BaseDir
    $relTail = $combined.Substring($baseFull.Length)
    $walk = $baseFull.TrimEnd('\')
    foreach ($seg in $relTail.Split('\')) {
        $walk = Join-Path $walk $seg
        if (Test-Path -LiteralPath $walk) {
            if (Test-IsReparsePoint -Path $walk) {
                throw "$FieldName traverses a reparse point beneath base directory: '$walk'."
            }
        }
    }
    return $combined
}

function Expand-UserScopedPath {
    param(
        [string]$Template,
        [string]$TargetUserHome
    )
    if ([string]::IsNullOrWhiteSpace($Template)) { return '' }
    $homeTrim = $TargetUserHome.TrimEnd('\')
    $out = $Template
    $out = [regex]::Replace($out, '%USERPROFILE%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $homeTrim }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $out = [regex]::Replace($out, '%LOCALAPPDATA%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) (Join-Path $homeTrim 'AppData\Local') }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $out = [regex]::Replace($out, '%APPDATA%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) (Join-Path $homeTrim 'AppData\Roaming') }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $out = [regex]::Replace($out, '%ProgramFiles\(x86\)%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) ${env:ProgramFiles(x86)} }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $out = [regex]::Replace($out, '%ProgramFiles%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $env:ProgramFiles }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $out = [regex]::Replace($out, '%ProgramData%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $env:ProgramData }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    return $out
}

function Test-IsReparsePoint {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Get-ShortPathHash {
    param([string]$Text, [int]$Len = 8)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text.ToLowerInvariant())
        $hash  = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hash) -replace '-', '').Substring(0, $Len).ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function New-CrossSessionMutex {
    param([string]$BaseName, [bool]$IsAdmin)
    $fullName = if ($IsAdmin) { "Global\$BaseName" } else { "Local\$BaseName" }
    try {
        if ($IsAdmin) {
            $sec = New-Object System.Security.AccessControl.MutexSecurity
            $sidSystem = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
            $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $rights = [System.Security.AccessControl.MutexRights]::FullControl
            $allow  = [System.Security.AccessControl.AccessControlType]::Allow
            $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($sidSystem, $rights, $allow)))
            $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($sidAdmins, $rights, $allow)))
            $created = $false
            return (New-Object System.Threading.Mutex($false, $fullName, [ref]$created, $sec))
        }
        return (New-Object System.Threading.Mutex($false, $fullName))
    } catch {
        # Fallback if Global\ already exists with existing ACL
        return (New-Object System.Threading.Mutex($false, $fullName))
    }
}

function Write-SyncLog {
    param(
        [ValidateSet('NOOP', 'CHANGED', 'OK', 'WARN', 'ERROR')]
        [string]$Level,
        [string]$Message,
        [bool]$IsAdmin = $false
    )
    if ([string]::IsNullOrWhiteSpace($LogFile)) { return }
    $mutex = $null
    $acquired = $false
    try {
        $normLog = [System.IO.Path]::GetFullPath($LogFile)
        $mutex = New-CrossSessionMutex -BaseName ('AiProxyGuardSyncLog_' + (Get-ShortPathHash -Text $normLog -Len 12)) -IsAdmin $IsAdmin
        try {
            $acquired = $mutex.WaitOne(5000)
        } catch [System.Threading.AbandonedMutexException] {
            $acquired = $true
        }
        if (-not $acquired) {
            throw "Timed out waiting for log mutex on $normLog"
        }

        $parent = Split-Path -Path $normLog -Parent
        if ($parent) {
            if (Test-Path -LiteralPath $parent) {
                if (Test-IsReparsePoint -Path $parent) {
                    throw "Refusing to write log inside reparse-point directory: $parent"
                }
            } else {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }
        }
        if ((Test-Path -LiteralPath $normLog) -and (Test-IsReparsePoint -Path $normLog)) {
            throw "Refusing to write log to reparse point: $normLog"
        }

        $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        $line = "$ts [$Level] $Message"
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

        if ($MaxLogLines -gt 0 -and (Test-Path -LiteralPath $normLog)) {
            $existing = [System.IO.File]::ReadAllLines($normLog, $utf8NoBom)
            $combined = New-Object System.Collections.Generic.List[string]
            foreach ($x in $existing) { $combined.Add($x) }
            $combined.Add($line)
            if ($combined.Count -gt $MaxLogLines) {
                $start = $combined.Count - $MaxLogLines
                $keep = $combined.GetRange($start, $MaxLogLines).ToArray()
                $tmpLog = "{0}.tmp.{1}.{2}" -f $normLog, $PID, ([Guid]::NewGuid().ToString('N').Substring(0, 8))
                [System.IO.File]::WriteAllLines($tmpLog, $keep, $utf8NoBom)
                if (Test-IsReparsePoint -Path $tmpLog) {
                    Remove-Item -LiteralPath $tmpLog -Force -ErrorAction SilentlyContinue
                    throw "Temp log unexpectedly became a reparse point: $tmpLog"
                }
                [System.IO.File]::Replace($tmpLog, $normLog, $null)
                return
            }
        }
        [System.IO.File]::AppendAllText($normLog, ($line + [Environment]::NewLine), $utf8NoBom)
    } catch {
        Write-Warning "Failed writing log file '${LogFile}': $($_.Exception.Message)"
    } finally {
        if ($mutex) {
            if ($acquired) {
                try { $mutex.ReleaseMutex() } catch {}
            }
            $mutex.Dispose()
        }
    }
}

function Test-IsAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Normalize-IpToken {
    param([string]$Token)
    $t = ([string]$Token).Trim().ToLowerInvariant() -replace '\s+', ''
    if ($t -eq '') { return '' }
    if ($t -match '^([^-]+)-([^-]+)$') {
        $a = $Matches[1]; $b = $Matches[2]
        $ipa = $null; $ipb = $null
        if ([System.Net.IPAddress]::TryParse($a, [ref]$ipa) -and [System.Net.IPAddress]::TryParse($b, [ref]$ipb)) {
            return ($ipa.ToString().ToLowerInvariant() + '-' + $ipb.ToString().ToLowerInvariant())
        }
        return "$a-$b"
    }
    if ($t -match '^([^/]+)/(\d+)$') {
        $addrPart = $Matches[1]; $prefix = [int]$Matches[2]
        $ip = $null
        if ([System.Net.IPAddress]::TryParse($addrPart, [ref]$ip)) {
            return ($ip.ToString().ToLowerInvariant() + '/' + $prefix)
        }
        return $t
    }
    $single = $null
    if ([System.Net.IPAddress]::TryParse($t, [ref]$single)) {
        return $single.ToString().ToLowerInvariant()
    }
    return $t
}

function Get-NormalizedAddressKey {
    param([object[]]$Addresses)
    $norm = New-Object System.Collections.Generic.List[string]
    foreach ($a in @($Addresses)) {
        if ($null -eq $a) { continue }
        $nt = Normalize-IpToken -Token ([string]$a)
        if ($nt -ne '') { $norm.Add($nt) }
    }
    $sorted = @($norm.ToArray() | Sort-Object -Unique)
    return ($sorted -join ',')
}

function Get-NormalizedFilterStrict {
    param(
        [object]$Value,
        [bool]$EmptyMeansUnset = $false
    )
    if ($null -eq $Value) {
        if ($EmptyMeansUnset) { return 'any' }
        return '<UNKNOWN>'
    }
    $parts = @($Value | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique)
    if ($parts.Count -eq 0) {
        if ($EmptyMeansUnset) { return 'any' }
        return '<UNKNOWN>'
    }
    return ($parts -join ',')
}

function Inspect-FirewallRuleFull {
    param([object]$Rule)
    try {
        $appF   = $Rule | Get-NetFirewallApplicationFilter -ErrorAction Stop
        $addrF  = $Rule | Get-NetFirewallAddressFilter -ErrorAction Stop
        $portF  = $Rule | Get-NetFirewallPortFilter -ErrorAction Stop
        $svcF   = $Rule | Get-NetFirewallServiceFilter -ErrorAction Stop
        $ifType = $Rule | Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop
        $ifF    = $Rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop
        $secF   = $Rule | Get-NetFirewallSecurityFilter -ErrorAction Stop

        return [PSCustomObject]@{
            Rule          = $Rule
            RuleName      = [string]$Rule.Name
            Display       = [string]$Rule.DisplayName
            Group         = [string]$Rule.Group
            Enabled       = [string]$Rule.Enabled
            Direction     = [string]$Rule.Direction
            Action        = [string]$Rule.Action
            Profile       = [string]$Rule.Profile
            Program       = [string]$appF.Program
            Package       = (Get-NormalizedFilterStrict -Value $appF.Package -EmptyMeansUnset $true)
            Owner         = (Get-NormalizedFilterStrict -Value $Rule.Owner -EmptyMeansUnset $true)
            LocalKey      = (Get-NormalizedFilterStrict -Value $addrF.LocalAddress -EmptyMeansUnset $false)
            RemoteKey     = (Get-NormalizedAddressKey -Addresses @($addrF.RemoteAddress))
            Protocol      = (Get-NormalizedFilterStrict -Value $portF.Protocol -EmptyMeansUnset $false)
            LocalPort     = (Get-NormalizedFilterStrict -Value $portF.LocalPort -EmptyMeansUnset $false)
            RemotePort    = (Get-NormalizedFilterStrict -Value $portF.RemotePort -EmptyMeansUnset $false)
            Service       = (Get-NormalizedFilterStrict -Value $svcF.Service -EmptyMeansUnset $false)
            InterfaceType = (Get-NormalizedFilterStrict -Value $ifType.InterfaceType -EmptyMeansUnset $false)
            Interface     = (Get-NormalizedFilterStrict -Value $ifF.InterfaceAlias -EmptyMeansUnset $false)
            LocalUser     = (Get-NormalizedFilterStrict -Value $secF.LocalUser -EmptyMeansUnset $false)
            RemoteUser    = (Get-NormalizedFilterStrict -Value $secF.RemoteUser -EmptyMeansUnset $false)
            ReadError     = $null
        }
    } catch {
        return [PSCustomObject]@{
            Rule          = $Rule
            RuleName      = [string]$Rule.Name
            Display       = [string]$Rule.DisplayName
            Group         = [string]$Rule.Group
            Enabled       = '<UNKNOWN>'
            Direction     = '<UNKNOWN>'
            Action        = '<UNKNOWN>'
            Profile       = '<UNKNOWN>'
            Program       = ''
            Package       = '<UNKNOWN>'
            Owner         = '<UNKNOWN>'
            LocalKey      = '<UNKNOWN>'
            RemoteKey     = '<UNKNOWN>'
            Protocol      = '<UNKNOWN>'
            LocalPort     = '<UNKNOWN>'
            RemotePort    = '<UNKNOWN>'
            Service       = '<UNKNOWN>'
            InterfaceType = '<UNKNOWN>'
            Interface     = '<UNKNOWN>'
            LocalUser     = '<UNKNOWN>'
            RemoteUser    = '<UNKNOWN>'
            ReadError     = $_.Exception.Message
        }
    }
}

function Test-RuleFiltersUnnarrowed {
    param([object]$Entry)
    if ($null -ne $Entry.ReadError) { return $false }
    return (
        $Entry.Protocol -eq 'any' -and
        $Entry.LocalPort -eq 'any' -and
        $Entry.RemotePort -eq 'any' -and
        $Entry.LocalKey -eq 'any' -and
        $Entry.Service -eq 'any' -and
        $Entry.InterfaceType -eq 'any' -and
        $Entry.Interface -eq 'any' -and
        $Entry.Package -eq 'any' -and
        $Entry.Owner -eq 'any' -and
        $Entry.LocalUser -eq 'any' -and
        $Entry.RemoteUser -eq 'any'
    )
}

function Test-RuleAligned {
    param(
        [object]$Entry,
        [hashtable]$Target,
        [string]$WantRemoteKey
    )
    if ($null -ne $Entry.ReadError) { return $false }
    if ($Entry.RuleName -ine $Target.RuleId) { return $false }
    if ($Entry.Display -cne $Target.Name) { return $false }
    if ($Entry.Group -cne $Target.Group) { return $false }
    if ($Entry.Program -ine $Target.Path) { return $false }
    if ($Entry.Enabled -ne 'True' -or $Entry.Direction -ne 'Outbound' -or $Entry.Action -ne 'Block' -or $Entry.Profile -ne 'Any') { return $false }
    if ($Entry.RemoteKey -ne $WantRemoteKey) { return $false }
    return (Test-RuleFiltersUnnarrowed -Entry $Entry)
}

function Get-FirewallEnforcementIssues {
    $issues = New-Object System.Collections.Generic.List[string]
    try {
        # Query effective ActiveStore profiles (reflects GPO merge & live firewall state)
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        foreach ($pf in $profiles) {
            if ([string]$pf.Enabled -ne 'True') {
                $issues.Add("ActiveProfileDisabled:$($pf.Name)")
            }
            if ([string]$pf.AllowLocalFirewallRules -eq 'False') {
                $issues.Add("LocalFirewallRulesBlockedByPolicy:$($pf.Name)")
            }
        }
    } catch {
        $issues.Add("ActiveFirewallProfileQueryError:$($_.Exception.Message)")
    }
    return $issues.ToArray()
}

function Get-ActiveStoreGroupMap {
    param([string]$GroupName)
    $map = @{}
    try {
        $activeRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Group $GroupName -ErrorAction Stop)
        foreach ($ar in $activeRules) {
            $ae = Inspect-FirewallRuleFull -Rule $ar
            if (-not $map.ContainsKey($ae.RuleName)) {
                $map[$ae.RuleName] = New-Object System.Collections.Generic.List[object]
            }
            $map[$ae.RuleName].Add($ae)
        }
        return [PSCustomObject]@{ Ok = $true; Map = $map; Error = $null }
    } catch {
        $fid = [string]$_.FullyQualifiedErrorId
        $msg = [string]$_.Exception.Message
        if ($fid -match 'CmdletizationQuery_NotFound' -or $msg -match 'No (matching )?MSFT_NetFirewallRule objects found') {
            return [PSCustomObject]@{ Ok = $true; Map = $map; Error = $null }
        }
        return [PSCustomObject]@{ Ok = $false; Map = $map; Error = $msg }
    }
}

function Get-ManagedRulesStrict {
    param([string]$GroupName)
    try {
        return @(Get-NetFirewallRule -Group $GroupName -ErrorAction Stop)
    } catch {
        $fid = [string]$_.FullyQualifiedErrorId
        $msg = [string]$_.Exception.Message
        if ($fid -match 'CmdletizationQuery_NotFound' -or $msg -match 'No (matching )?MSFT_NetFirewallRule objects found') {
            return @()
        }
        throw "Failed to enumerate managed firewall rules in group '$GroupName': $msg"
    }
}

function Resolve-DirectoryJunctionChain {
    param(
        [string]$StartPath,
        [int]$MaxHops = 5
    )
    $current = $StartPath
    for ($hop = 0; $hop -lt $MaxHops; $hop++) {
        if (-not (Test-Path -LiteralPath $current)) {
            return $null
        }
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if (-not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            return $item.FullName
        }
        $rawTargets = @($item.Target | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        if ($rawTargets.Count -eq 0) {
            return $null
        }
        $next = [string]$rawTargets[0]
        if ($next.StartsWith('\??\')) {
            $next = $next.Substring(4)
        }
        if (-not [System.IO.Path]::IsPathRooted($next)) {
            $parentDir = Split-Path -Path $item.FullName -Parent
            $next = [System.IO.Path]::GetFullPath((Join-Path $parentDir $next))
        }
        $current = $next
    }
    throw "Junction resolution exceeded $MaxHops hops starting at: $StartPath"
}

function Get-VersionFromPackageDir {
    param([string]$DirPath)
    $leaf = Split-Path -Path $DirPath -Leaf
    if ($leaf -match '^(?:AnthropicPBC\.)?Claude_([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)_') {
        try { return [version]$Matches[1] } catch {}
    }
    return [version]'0.0.0.0'
}

function Resolve-ClaudePackages {
    param(
        [System.Collections.Generic.List[string]]$DiscoveryErrors,
        [bool]$IsAdmin
    )
    $byPath = @{}
    $sourcesSucceeded = 0

    $addPkg = {
        param([string]$Loc, [string]$VerText)
        if ([string]::IsNullOrWhiteSpace($Loc)) { return }
        if (-not (Test-Path -LiteralPath $Loc -PathType Container)) { return }
        $full = (Get-Item -LiteralPath $Loc -Force -ErrorAction Stop).FullName.TrimEnd('\')
        $key = $full.ToLowerInvariant()
        $verObj = [version]'0.0.0.0'
        if (-not [string]::IsNullOrWhiteSpace($VerText)) {
            try { $verObj = [version]$VerText } catch { $verObj = Get-VersionFromPackageDir -DirPath $full }
        } else {
            $verObj = Get-VersionFromPackageDir -DirPath $full
        }
        if (-not $byPath.ContainsKey($key)) {
            $byPath[$key] = [PSCustomObject]@{ Location = $full; Version = $verObj; VersionStr = $verObj.ToString() }
        }
    }

    $isSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18')
    $trustedFamilies = @('Claude_pzs8sxrjxfjjc', 'AnthropicPBC.Claude_fnn82j28hfe8t')
    $pkgNames = @('Claude', 'AnthropicPBC.Claude')

    # Source 1: current-user Appx packages (skipped under SYSTEM)
    if (-not $isSystem) {
        foreach ($pn in $pkgNames) {
            try {
                $uPkgs = @(Get-AppxPackage -Name $pn -ErrorAction Stop)
                $sourcesSucceeded++
                foreach ($p in $uPkgs) {
                    if ($trustedFamilies -contains $p.PackageFamilyName) {
                        & $addPkg $p.InstallLocation $p.Version
                    }
                }
            } catch {
                $DiscoveryErrors.Add("Get-AppxPackage(current,$pn): $($_.Exception.Message)")
            }
        }
    }

    # Source 2: all-users Appx packages (official MSIX + Microsoft Store, publisher-pinned)
    if ($IsAdmin -or $isSystem) {
        foreach ($pn in $pkgNames) {
            try {
                $aPkgs = @(Get-AppxPackage -Name $pn -AllUsers -ErrorAction Stop)
                $sourcesSucceeded++
                foreach ($p in $aPkgs) {
                    if ($trustedFamilies -contains $p.PackageFamilyName) {
                        & $addPkg $p.InstallLocation $p.Version
                    }
                }
            } catch {
                $DiscoveryErrors.Add("Get-AppxPackage(AllUsers,$pn): $($_.Exception.Message)")
            }
        }
    }

    # Source 3: direct WindowsApps scan on all local fixed volumes (publisher-pinned; no loose fallback)
    if ($IsAdmin -or $isSystem) {
        $waRoots = New-Object System.Collections.Generic.List[string]
        $defaultWa = Join-Path $env:ProgramFiles 'WindowsApps'
        if (Test-Path -LiteralPath $defaultWa -PathType Container) { $waRoots.Add($defaultWa) }
        try {
            foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
                if ($drv.DriveType -eq [System.IO.DriveType]::Fixed -and $drv.IsReady) {
                    $cand = Join-Path $drv.RootDirectory.FullName 'WindowsApps'
                    if ((Test-Path -LiteralPath $cand -PathType Container) -and ($waRoots -notcontains $cand)) {
                        $waRoots.Add($cand)
                    }
                }
            }
        } catch {}

        foreach ($wa in $waRoots) {
            try {
                foreach ($pat in @('Claude_*__pzs8sxrjxfjjc', 'AnthropicPBC.Claude_*__fnn82j28hfe8t')) {
                    foreach ($d in @(Get-ChildItem -LiteralPath $wa -Directory -Force -Filter $pat -ErrorAction Stop)) {
                        & $addPkg $d.FullName ''
                    }
                }
                $sourcesSucceeded++
            } catch {
                $DiscoveryErrors.Add("WindowsApps scan ($wa): $($_.Exception.Message)")
            }
        }
    }

    # Source 4: active CoworkVMService image path (publisher-pinned hint)
    try {
        $svcCim = Get-CimInstance -ClassName Win32_Service -Filter "Name='CoworkVMService'" -ErrorAction Stop
        if ($svcCim -and $svcCim.PathName) {
            $raw = $svcCim.PathName.Trim()
            if ($raw -match '^"([^"]+)"') { $exePath = $Matches[1] } else { $exePath = ($raw -split '\s+')[0] }
            if ($exePath -match '^(.*\\WindowsApps\\(?:Claude_[^\\]+__pzs8sxrjxfjjc|AnthropicPBC\.Claude_[^\\]+__fnn82j28hfe8t))\\') {
                & $addPkg $Matches[1] ''
            }
        }
    } catch {
        # Non-fatal hint source
    }

    $list = @($byPath.Values | Sort-Object -Property @{ Expression = 'Version'; Descending = $true }, @{ Expression = 'Location'; Descending = $false })
    return [PSCustomObject]@{
        Packages         = $list
        SourcesSucceeded = $sourcesSucceeded
    }
}

function Resolve-SingleLocalJunction {
    param([string]$Path)
    $link = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($link.LinkType -ne 'Junction') {
        throw "Unsupported reparse point type '$($link.LinkType)' at: $Path"
    }
    $dests = @($link.Target | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($dests.Count -ne 1) {
        throw "Unexpected junction target count for: $Path"
    }
    $target = [string]$dests[0]
    if ($target.StartsWith('\??\')) { $target = $target.Substring(4) }
    $norm = Assert-LocalAbsolutePath -Path $target -FieldName "junction target of $Path"
    $normTrim = $norm.TrimEnd('\')
    if ($normTrim -match '^[A-Za-z]:$') {
        throw "Junction target cannot be a drive root: $norm"
    }
    $rootDrive = [System.IO.Path]::GetPathRoot($normTrim)
    $drvInfo = New-Object System.IO.DriveInfo($rootDrive)
    if ($drvInfo.DriveType -ne [System.IO.DriveType]::Fixed) {
        throw "Junction target must reside on a local fixed drive: $normTrim"
    }
    if (-not (Test-Path -LiteralPath $normTrim -PathType Container)) {
        throw "Junction target directory does not exist: $normTrim"
    }
    if (Test-IsReparsePoint -Path $normTrim) {
        throw "Refusing chained reparse point target: $normTrim"
    }
    return $normTrim
}

function Find-ClaudeExecutables {
    param(
        [string]$BasePath,
        [string]$Layout,
        [string]$FileFilter,
        [bool]$Recurse,
        [bool]$SkipWildcardParentReparsePoints,
        [System.Collections.Generic.List[string]]$DiscoveryErrors
    )
    # Walk from drive root so any reparse point along BasePath or its ancestors is rejected
    # before reading children. Only script-owned layout components contain wildcards.
    $baseFull  = [System.IO.Path]::GetFullPath($BasePath).TrimEnd('\')
    $driveRoot = [System.IO.Path]::GetPathRoot($baseFull)
    $baseParts = @($baseFull.Substring($driveRoot.Length).Split('\') | Where-Object { $_ })
    $layParts  = @($Layout.Split('\') | Where-Object { $_ })
    $parts     = $baseParts + $layParts

    $pending = New-Object 'System.Collections.Generic.Stack[object]'
    $pending.Push(@{ Path = $driveRoot; Index = 0; Optional = $false; FromWildcardParent = $false })

    while ($pending.Count -gt 0) {
        $node = $pending.Pop()
        try {
            try {
                $attributes = [System.IO.File]::GetAttributes($node.Path)
            } catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] {
                if ($node.Optional) { continue }
                throw
            }
            if ($attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                if ($SkipWildcardParentReparsePoints -and $node.FromWildcardParent) {
                    continue
                }
                throw "Refusing reparse point: $($node.Path)"
            }
            if (-not ($attributes -band [System.IO.FileAttributes]::Directory)) {
                throw "Expected a directory: $($node.Path)"
            }

            if ($node.Index -lt $parts.Count) {
                $part      = $parts[$node.Index]
                $isLayout  = ($node.Index -ge $baseParts.Count)
                $nextIndex = $node.Index + 1
                $isLastLay = ($nextIndex -eq $parts.Count)
                if ($isLayout -and $part.Contains('*')) {
                    foreach ($dir in @(Get-ChildItem -LiteralPath $node.Path -Directory -Filter $part -Force -ErrorAction Stop)) {
                        if ($dir.Name -like $part) {
                            $pending.Push(@{
                                Path               = $dir.FullName
                                Index              = $nextIndex
                                Optional           = $false
                                FromWildcardParent = (-not $isLastLay)
                            })
                        }
                    }
                } else {
                    $pending.Push(@{
                        Path               = (Join-Path $node.Path $part)
                        Index              = $nextIndex
                        Optional           = $isLayout
                        FromWildcardParent = $false
                    })
                }
                continue
            }

            # Enumerate one directory at a time; never let provider -Recurse follow links
            $enumFilter = if ($Recurse) { '*' } else { $FileFilter }
            foreach ($child in @(Get-ChildItem -LiteralPath $node.Path -Filter $enumFilter -Force -ErrorAction Stop)) {
                if ($child.PSIsContainer) {
                    if ($Recurse) {
                        $pending.Push(@{
                            Path               = $child.FullName
                            Index              = $node.Index
                            Optional           = $false
                            FromWildcardParent = $false
                        })
                    }
                } elseif ($child.Name -like $FileFilter) {
                    if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                        $DiscoveryErrors.Add("Claude executable scan: refusing reparse point: $($child.FullName)")
                    } else {
                        $child.FullName
                    }
                }
            }
        } catch {
            $DiscoveryErrors.Add("Claude executable scan ($($node.Path)): $($_.Exception.Message)")
        }
    }
}

function Parse-StrictTargetsJson {
    param(
        [string]$JsonPath,
        [string]$TargetUserHome
    )
    if (-not (Test-Path -LiteralPath $JsonPath -PathType Leaf)) {
        throw "TargetsJson file not found: $JsonPath"
    }
    if (Test-IsReparsePoint -Path $JsonPath) {
        throw "Refusing to load reparse-point TargetsJson: $JsonPath"
    }
    $rawJson = [System.IO.File]::ReadAllText($JsonPath, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
    $cfgObj  = $rawJson | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $cfgObj -or $null -eq $cfgObj.PSObject.Properties['targets'] -or $cfgObj.targets -isnot [System.Array]) {
        throw "TargetsJson must contain a JSON array property named 'targets': $JsonPath"
    }
    $result = New-Object System.Collections.Generic.List[hashtable]
    foreach ($entry in @($cfgObj.targets)) {
        $kind = [string]$entry.kind
        $scopeName = if ($null -ne $entry.scope -and [string]$entry.scope -ne '') { [string]$entry.scope } else { 'strict-loopback' }
        if ($scopeName -notin @('strict-loopback', 'public-block')) {
            throw "Unsupported scope '$scopeName' in TargetsJson. Allowed: strict-loopback, public-block."
        }
        $isOpt = $false
        if ($null -ne $entry.PSObject.Properties['optional']) {
            if ($entry.optional -isnot [bool]) {
                throw "Field 'optional' in TargetsJson must be a JSON boolean (true/false), not string/other."
            }
            $isOpt = [bool]$entry.optional
        }
        $descText = if ($null -ne $entry.description -and [string]$entry.description -ne '') { [string]$entry.description } else { "AiProxyGuard managed outbound lock ($scopeName)." }

        switch ($kind) {
            'static' {
                Assert-ValidLabel -Value ([string]$entry.name) -FieldName 'target.name'
                $p = Assert-LocalAbsolutePath -Path (Expand-UserScopedPath -Template ([string]$entry.path) -TargetUserHome $TargetUserHome) -FieldName "target($($entry.name)).path"
                $result.Add(@{ Kind = 'static'; Name = [string]$entry.name; Path = $p; Scope = $scopeName; Optional = $isOpt; Desc = $descText })
            }
            'junction-binary' {
                Assert-ValidLabel -Value ([string]$entry.name) -FieldName 'target.name'
                $jDir = Assert-LocalAbsolutePath -Path (Expand-UserScopedPath -Template ([string]$entry.junctionDir) -TargetUserHome $TargetUserHome) -FieldName "target($($entry.name)).junctionDir"
                $relExe = [string]$entry.relativeExe
                $null = Assert-ChildUnderBase -BaseDir $jDir -RelativePath $relExe -FieldName "target($($entry.name)).relativeExe"
                $result.Add(@{ Kind = 'junction-binary'; Name = [string]$entry.name; JunctionDir = $jDir; RelativeExe = $relExe; Scope = $scopeName; Optional = $isOpt; Desc = $descText })
            }
            'dynamic-glob' {
                Assert-ValidLabel -Value ([string]$entry.namePrefix) -FieldName 'target.namePrefix'
                $rDir = Assert-LocalAbsolutePath -Path (Expand-UserScopedPath -Template ([string]$entry.rootDir) -TargetUserHome $TargetUserHome) -FieldName "target($($entry.namePrefix)).rootDir"
                $flt  = [string]$entry.filter
                if ([string]::IsNullOrWhiteSpace($flt) -or $flt -match '[\\/:"<>|\x00-\x1f]') {
                    throw "Invalid filter '$flt' in dynamic-glob '$($entry.namePrefix)'."
                }
                $result.Add(@{ Kind = 'dynamic-glob'; NamePrefix = [string]$entry.namePrefix; RootDir = $rDir; Filter = $flt; Scope = $scopeName; Optional = $isOpt; Desc = $descText })
            }
            default {
                throw "Unsupported target kind '$kind' in TargetsJson. Allowed: static, junction-binary, dynamic-glob."
            }
        }
    }
    return $result.ToArray()
}

$isAdmin = Test-IsAdministrator

if (-not $DryRun -and -not $isAdmin) {
    $errMsg = 'Administrator privileges are required. Re-run in an elevated PowerShell window, or pass -DryRun to preview targets.'
    Write-SyncLog -Level 'ERROR' -Message $errMsg -IsAdmin $false
    throw $errMsg
}

$syncMutex = $null
$syncMutexHeld = $false

try {
    Assert-ValidRulePrefix -Prefix $RulePrefix
    $UserHome = Assert-ValidUserHome -Path $UserHome

    if (-not $DryRun) {
        $syncMutex = New-CrossSessionMutex -BaseName ('AiProxyGuardRuleSync_' + (Get-ShortPathHash -Text $RulePrefix -Len 12)) -IsAdmin $isAdmin
        try {
            $syncMutexHeld = $syncMutex.WaitOne(30000)
        } catch [System.Threading.AbandonedMutexException] {
            $syncMutexHeld = $true
        }
        if (-not $syncMutexHeld) {
            throw "Timed out waiting for concurrent sync mutex for prefix '$RulePrefix'."
        }
    }

    $strictLoopbackBlock = @(
        '0.0.0.0-126.255.255.255',
        '128.0.0.0-255.255.255.255',
        '::',
        '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    )

    $publicBlock = @(
        '0.0.0.0-9.255.255.255',
        '11.0.0.0-100.63.255.255',
        '100.128.0.0-126.255.255.255',
        '128.0.0.0-172.15.255.255',
        '172.32.0.0-192.167.255.255',
        '192.169.0.0-255.255.255.255',
        '::',
        '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    )

    $discoveryErrors = New-Object System.Collections.Generic.List[string]
    $missingTargets  = New-Object System.Collections.Generic.List[string]
    $targets         = New-Object System.Collections.Generic.List[hashtable]

    $addTarget = {
        param([string]$DisplayName, [string]$ExePath, [string[]]$RemoteArr, [string]$ScopeName, [string]$DescText)
        $normExe = [System.IO.Path]::GetFullPath($ExePath)
        $ruleId  = "$RulePrefix-" + (Get-ShortPathHash -Text "$RulePrefix|$ScopeName|$normExe" -Len 12)
        $targets.Add(@{
            RuleId = $ruleId
            Group  = $RulePrefix
            Name   = $DisplayName
            Path   = $normExe
            Remote = $RemoteArr
            Scope  = $ScopeName
            Desc   = $DescText
        })
    }

    # 1. Built-in Claude Code CLI (checks ~/.local/bin/claude.exe and %LOCALAPPDATA%\Programs\claude\claude.exe)
    if (-not $SkipClaudeCli) {
        $cliCandidates = @(
            (Join-Path $UserHome '.local\bin\claude.exe'),
            (Join-Path $UserHome 'AppData\Local\Programs\claude\claude.exe')
        )
        $foundCli = New-Object System.Collections.Generic.List[string]
        foreach ($cc in $cliCandidates) {
            if (Test-Path -LiteralPath $cc -PathType Leaf) { $foundCli.Add($cc) }
        }
        if ($foundCli.Count -eq 0 -and $RequireClaudeCli) {
            & $addTarget "$RulePrefix Claude Code outbound loopback only" $cliCandidates[0] $strictLoopbackBlock 'strict-loopback' 'Block all non-loopback IPv4/IPv6 outbound for Claude Code CLI; allow loopback proxy only.'
        } else {
            for ($ci = 0; $ci -lt $foundCli.Count; $ci++) {
                $cName = if ($ci -eq 0) { "$RulePrefix Claude Code outbound loopback only" } else { "$RulePrefix Claude Code ($ci) outbound loopback only" }
                & $addTarget $cName $foundCli[$ci] $strictLoopbackBlock 'strict-loopback' 'Block all non-loopback IPv4/IPv6 outbound for Claude Code CLI; allow loopback proxy only.'
            }
        }
    }

    # 2. Built-in MSIX / Store Claude Desktop (all on-disk versions + all helper .exe)
    $storeDiscoveryClean  = $true
    $helperDiscoveryClean = $true
    $claudePkgs           = @()
    if (-not $SkipClaudeDesktop) {
        $storeDiscovery = Resolve-ClaudePackages -DiscoveryErrors $discoveryErrors -IsAdmin $isAdmin
        $storeDiscoveryClean = ($discoveryErrors.Count -eq 0 -and $storeDiscovery.SourcesSucceeded -gt 0)
        $claudePkgs = @($storeDiscovery.Packages)

        if ($claudePkgs.Count -gt 0) {
            $verCounts = @{}
            foreach ($p in $claudePkgs) {
                $vk = $p.VersionStr.ToLowerInvariant()
                $verCounts[$vk] = if ($verCounts.ContainsKey($vk)) { $verCounts[$vk] + 1 } else { 1 }
            }
            $sshHelpers = @('claude-ssh-broker', 'claude-ssh-proxy')

            for ($pi = 0; $pi -lt $claudePkgs.Count; $pi++) {
                $pkg = $claudePkgs[$pi]
                $cdExe = Join-Path $pkg.Location 'app\claude.exe'
                $cwExe = Join-Path $pkg.Location 'app\resources\cowork-svc.exe'
                if (Test-Path -LiteralPath $cdExe) { $cdExe = (Get-Item -LiteralPath $cdExe -Force).FullName }
                if (Test-Path -LiteralPath $cwExe) { $cwExe = (Get-Item -LiteralPath $cwExe -Force).FullName }

                $vk = $pkg.VersionStr.ToLowerInvariant()
                $h8Pkg = Get-ShortPathHash -Text $pkg.Location -Len 8
                $vTag = if ($pkg.VersionStr -eq '0.0.0.0') { $h8Pkg } elseif ($verCounts[$vk] -gt 1) { "$($pkg.VersionStr)-$h8Pkg" } else { $pkg.VersionStr }

                if ($pi -eq 0) {
                    $cdName = "$RulePrefix Claude Desktop outbound loopback only"
                    $cwName = "$RulePrefix Claude Desktop cowork-svc outbound loopback only"
                } else {
                    $cdName = "$RulePrefix Claude Desktop ($vTag) outbound loopback only"
                    $cwName = "$RulePrefix Claude Desktop cowork-svc ($vTag) outbound loopback only"
                }
                & $addTarget $cdName $cdExe $strictLoopbackBlock 'strict-loopback' 'Block all non-loopback IPv4/IPv6 outbound for MSIX/Store Claude Desktop; allow loopback proxy only.'
                & $addTarget $cwName $cwExe $strictLoopbackBlock 'strict-loopback' 'Block all non-loopback IPv4/IPv6 outbound for Claude Desktop cowork-svc; allow loopback proxy only.'

                try {
                    $corePathSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
                    [void]$corePathSet.Add($cdExe)
                    [void]$corePathSet.Add($cwExe)
                    # Include -Force so hidden helper executables cannot escape discovery
                    $allPkgExes = @(Get-ChildItem -LiteralPath $pkg.Location -Filter '*.exe' -Recurse -File -Force -ErrorAction Stop | Sort-Object FullName)
                    $helperFiles = New-Object System.Collections.Generic.List[object]
                    $stemCounts = @{}
                    foreach ($ef in $allPkgExes) {
                        if ($corePathSet.Contains($ef.FullName)) { continue }
                        $helperFiles.Add($ef)
                        $stKey = [System.IO.Path]::GetFileNameWithoutExtension($ef.Name).ToLowerInvariant()
                        $stemCounts[$stKey] = if ($stemCounts.ContainsKey($stKey)) { $stemCounts[$stKey] + 1 } else { 1 }
                    }
                    foreach ($hf in $helperFiles) {
                        $stem = [System.IO.Path]::GetFileNameWithoutExtension($hf.Name)
                        $stKey = $stem.ToLowerInvariant()
                        $hLabel = if ($stemCounts[$stKey] -gt 1) { "$stem-" + (Get-ShortPathHash -Text $hf.FullName -Len 8) } else { $stem }
                        $hName = if ($pi -eq 0) { "$RulePrefix Claude Desktop helper $hLabel outbound loopback only" } else { "$RulePrefix Claude Desktop helper $hLabel ($vTag) outbound loopback only" }
                        $usePublic = ($AllowLanForClaudeSsh -and ($sshHelpers -contains $stKey))
                        $hRemote = if ($usePublic) { $publicBlock } else { $strictLoopbackBlock }
                        $hScope  = if ($usePublic) { 'public-block' } else { 'strict-loopback' }
                        & $addTarget $hName $hf.FullName $hRemote $hScope "Block outbound traffic ($hScope) for Claude Desktop helper binary."
                    }
                } catch {
                    $helperDiscoveryClean = $false
                    $discoveryErrors.Add("Claude helper scan ($($pkg.Location)): $($_.Exception.Message)")
                }
            }
        } else {
            $helperDiscoveryClean = $false
            $missingTargets.Add('MSIX/Store Claude Desktop package (no trusted Claude_* or AnthropicPBC.Claude_* found)')
            Write-Warning 'MSIX/Store Claude Desktop package not found; existing Claude Desktop rules left untouched.'
        }
    }

    # 2b. Built-in Claude Desktop embedded claude-code binaries (%LOCALAPPDATA%\Claude-Data\*\claude-code\*\*\*.exe)
    $embeddedDiscoveryClean = $true
    if (-not $SkipClaudeEmbeddedCode) {
        $errBefore = $discoveryErrors.Count
        $embFiles = @(Find-ClaudeExecutables -BasePath $UserHome -Layout 'AppData\Local\Claude-Data\*\claude-code' -FileFilter '*.exe' -Recurse $true -SkipWildcardParentReparsePoints $false -DiscoveryErrors $discoveryErrors)
        $embeddedDiscoveryClean = ($discoveryErrors.Count -eq $errBefore)
        $seenEmb = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($ef in ($embFiles | Sort-Object)) {
            $normEf = [System.IO.Path]::GetFullPath($ef)
            if (-not $seenEmb.Add($normEf)) { continue }
            $tag = Get-ShortPathHash -Text $normEf -Len 12
            & $addTarget "$RulePrefix Claude Desktop embedded Code ($tag) outbound loopback only" $normEf $strictLoopbackBlock 'strict-loopback' 'Block all non-loopback IPv4/IPv6 outbound for Claude Desktop embedded Code executable; allow loopback proxy only.'
        }
    }

    # 2c. Built-in global npm Claude Agent SDK binaries (@anthropic-ai/claude-agent-sdk*/claude.exe)
    $npmSdkDiscoveryClean = $true
    if (-not $SkipClaudeNpmSdk) {
        $errBefore = $discoveryErrors.Count
        $effectiveNpmDir = ''
        $explicitNpm = (-not [string]::IsNullOrWhiteSpace($NpmGlobalDir))
        if ($explicitNpm) {
            $expandedNpm = Expand-UserScopedPath -Template $NpmGlobalDir -TargetUserHome $UserHome
            $effectiveNpmDir = (Assert-LocalAbsolutePath -Path $expandedNpm -FieldName 'NpmGlobalDir').TrimEnd('\')
            if ($effectiveNpmDir -match '^[A-Za-z]:$') {
                throw "NpmGlobalDir cannot be a drive root: $NpmGlobalDir"
            }
            if (-not (Test-Path -LiteralPath $effectiveNpmDir -PathType Container)) {
                throw "NpmGlobalDir directory does not exist: $effectiveNpmDir"
            }
            if (Test-IsReparsePoint -Path $effectiveNpmDir) {
                throw "Refusing reparse point NpmGlobalDir: $effectiveNpmDir"
            }
        } else {
            $defaultNpmDir = Join-Path $UserHome 'AppData\Roaming\npm'
            if (Test-Path -LiteralPath $defaultNpmDir) {
                try {
                    # Verify every ancestor above AppData\Roaming\npm is free of reparse points
                    $npmDrive = [System.IO.Path]::GetPathRoot($defaultNpmDir)
                    $npmParent = Split-Path -Path $defaultNpmDir -Parent
                    $walkAnc = $npmDrive.TrimEnd('\')
                    foreach ($seg in ($npmParent.Substring($npmDrive.Length).Split('\') | Where-Object { $_ })) {
                        $walkAnc = "$walkAnc\$seg"
                        if (Test-IsReparsePoint -Path $walkAnc) {
                            throw "Refusing reparse point ancestor: $walkAnc"
                        }
                    }
                    if (Test-IsReparsePoint -Path $defaultNpmDir) {
                        $effectiveNpmDir = Resolve-SingleLocalJunction -Path $defaultNpmDir
                        Write-Warning 'Detected junction at %APPDATA%\npm; resolved single local hop for WFP matching. Pass -NpmGlobalDir <physical-path> when installing the SYSTEM task to pin the path explicitly.'
                    } else {
                        $effectiveNpmDir = $defaultNpmDir
                    }
                } catch {
                    $discoveryErrors.Add("Claude npm SDK root ($defaultNpmDir): $($_.Exception.Message)")
                }
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($effectiveNpmDir)) {
            $npmLayouts = @(
                'node_modules\@anthropic-ai\claude-agent-sdk*',
                'node_modules\*\node_modules\@anthropic-ai\claude-agent-sdk*',
                'node_modules\@*\*\node_modules\@anthropic-ai\claude-agent-sdk*'
            )
            $npmFiles = New-Object System.Collections.Generic.List[string]
            foreach ($nl in $npmLayouts) {
                foreach ($nf in @(Find-ClaudeExecutables -BasePath $effectiveNpmDir -Layout $nl -FileFilter 'claude.exe' -Recurse $false -SkipWildcardParentReparsePoints $true -DiscoveryErrors $discoveryErrors)) {
                    $npmFiles.Add($nf)
                }
            }
            $seenNpm = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($nf in ($npmFiles | Sort-Object)) {
                $normNf = [System.IO.Path]::GetFullPath($nf)
                if (-not $seenNpm.Add($normNf)) { continue }
                $tag = Get-ShortPathHash -Text $normNf -Len 12
                & $addTarget "$RulePrefix Claude npm SDK ($tag) outbound loopback only" $normNf $strictLoopbackBlock 'strict-loopback' 'Block all non-loopback IPv4/IPv6 outbound for npm Claude Agent SDK executable; allow loopback proxy only.'
            }
        }
        $npmSdkDiscoveryClean = ($discoveryErrors.Count -eq $errBefore)
    }

    # 3. Optional extra targets from -TargetsJson (strictly validated)
    $extraDiscoveryClean = $true
    if (-not [string]::IsNullOrWhiteSpace($TargetsJson)) {
        $parsedExtras = Parse-StrictTargetsJson -JsonPath $TargetsJson -TargetUserHome $UserHome
        foreach ($ex in $parsedExtras) {
            $remoteArr = if ($ex.Scope -eq 'public-block') { $publicBlock } else { $strictLoopbackBlock }
            switch ($ex.Kind) {
                'static' {
                    if ($ex.Optional -and -not (Test-Path -LiteralPath $ex.Path -PathType Leaf)) { continue }
                    & $addTarget "$RulePrefix $($ex.Name) outbound loopback only" $ex.Path $remoteArr $ex.Scope $ex.Desc
                }
                'junction-binary' {
                    if (-not (Test-Path -LiteralPath $ex.JunctionDir)) {
                        if (-not $ex.Optional) { $missingTargets.Add("$($ex.Name) junction dir ($($ex.JunctionDir))") }
                        continue
                    }
                    $jExe = Assert-ChildUnderBase -BaseDir $ex.JunctionDir -RelativePath $ex.RelativeExe -FieldName "target($($ex.Name)).relativeExe"
                    & $addTarget "$RulePrefix $($ex.Name) outbound loopback only" $jExe $remoteArr $ex.Scope $ex.Desc
                    try {
                        $resolvedDir = Resolve-DirectoryJunctionChain -StartPath $ex.JunctionDir -MaxHops 5
                        if ($resolvedDir) {
                            $realExe = Assert-ChildUnderBase -BaseDir $resolvedDir -RelativePath $ex.RelativeExe -FieldName "target($($ex.Name)).resolvedExe"
                            if ($realExe -ine $jExe) {
                                & $addTarget "$RulePrefix $($ex.Name) realpath outbound loopback only" $realExe $remoteArr $ex.Scope "$($ex.Desc) (resolved non-junction path for WFP)."
                            }
                        } else {
                            $extraDiscoveryClean = $false
                            $discoveryErrors.Add("Failed to resolve junction target for '$($ex.Name)': $($ex.JunctionDir)")
                        }
                    } catch {
                        $extraDiscoveryClean = $false
                        $discoveryErrors.Add("Junction error for '$($ex.Name)': $($_.Exception.Message)")
                    }
                }
                'dynamic-glob' {
                    if (Test-Path -LiteralPath $ex.RootDir -PathType Container) {
                        try {
                            $files = @(Get-ChildItem -LiteralPath $ex.RootDir -Filter $ex.Filter -Recurse -File -Force -ErrorAction Stop | Sort-Object FullName)
                            if ($files.Count -eq 0 -and -not $ex.Optional) {
                                $missingTargets.Add("$($ex.NamePrefix) matched 0 files under $($ex.RootDir) (filter=$($ex.Filter))")
                                continue
                            }
                            $tagCounts = @{}
                            foreach ($gf in $files) {
                                $bt = $gf.Directory.Name.ToLowerInvariant()
                                $tagCounts[$bt] = if ($tagCounts.ContainsKey($bt)) { $tagCounts[$bt] + 1 } else { 1 }
                            }
                            foreach ($gf in $files) {
                                $bt = $gf.Directory.Name
                                $btKey = $bt.ToLowerInvariant()
                                $lbl = if ($tagCounts[$btKey] -gt 1) {
                                    $pName = if ($gf.Directory.Parent) { $gf.Directory.Parent.Name } else { 'ver' }
                                    "$pName-$bt-" + (Get-ShortPathHash -Text $gf.FullName -Len 8)
                                } else { $bt }
                                & $addTarget "$RulePrefix $($ex.NamePrefix) ($lbl) outbound loopback only" $gf.FullName $remoteArr $ex.Scope $ex.Desc
                            }
                        } catch {
                            $extraDiscoveryClean = $false
                            $discoveryErrors.Add("dynamic-glob '$($ex.NamePrefix)' scan failed: $($_.Exception.Message)")
                        }
                    } else {
                        if (-not $ex.Optional) {
                            $missingTargets.Add("$($ex.NamePrefix) rootDir ($($ex.RootDir))")
                        }
                    }
                }
            }
        }
    }

    # Ensure deterministic unique RuleId and DisplayName before touching firewall
    $activeRuleIds = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $activeNames   = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($t in $targets) {
        if (-not $activeRuleIds.Add($t.RuleId)) {
            throw "Duplicate target RuleId generated (same binary listed twice): $($t.Path)"
        }
        if (-not $activeNames.Add($t.Name)) {
            throw "Duplicate target rule DisplayName generated: $($t.Name)"
        }
    }

    # Enumerate ONLY our owned rule group (strict error handling; never silently treat query errors as empty)
    $existingByRuleId = @{}
    $staleRules       = New-Object System.Collections.Generic.List[object]
    $allManaged       = @(Get-ManagedRulesStrict -GroupName $RulePrefix)
    $allDiscoveryClean = ($discoveryErrors.Count -eq 0 -and $storeDiscoveryClean -and $helperDiscoveryClean -and $embeddedDiscoveryClean -and $npmSdkDiscoveryClean -and $extraDiscoveryClean -and ($SkipClaudeDesktop -or $claudePkgs.Count -gt 0))

    foreach ($r in $allManaged) {
        $entry = Inspect-FirewallRuleFull -Rule $r
        if ($activeRuleIds.Contains($entry.RuleName)) {
            if (-not $existingByRuleId.ContainsKey($entry.RuleName)) {
                $existingByRuleId[$entry.RuleName] = New-Object System.Collections.Generic.List[object]
            }
            $existingByRuleId[$entry.RuleName].Add($entry)
        } elseif ($allDiscoveryClean) {
            # Owned by our -Group but no longer in active target inventory -> retire AFTER new rules are verified
            $staleRules.Add($entry)
        }
    }

    # Check active Windows Firewall enforcement profiles (detect disabled profile or GPO LocalFirewallRules=False)
    $enforcementIssues = @(Get-FirewallEnforcementIssues)

    # Compute exact execution plan using unified Test-RuleAligned
    $plan = New-Object System.Collections.Generic.List[object]
    $expectedActiveTargets = New-Object System.Collections.Generic.List[hashtable]
    $pendingChanges = 0

    foreach ($t in $targets) {
        $existsOnDisk  = Test-Path -LiteralPath $t.Path -PathType Leaf
        $wantRemoteKey = Get-NormalizedAddressKey -Addresses $t.Remote
        $curArr = if ($existingByRuleId.ContainsKey($t.RuleId)) { $existingByRuleId[$t.RuleId].ToArray() } else { @() }

        $op = 'NOOP'
        if (-not $existsOnDisk) {
            $op = 'SKIP_MISSING'
            $missingTargets.Add("$($t.Name) -> $($t.Path)")
        } else {
            $expectedActiveTargets.Add($t)
            if ($curArr.Count -eq 0) {
                $op = 'CREATE'
                $pendingChanges++
            } elseif ($curArr.Count -gt 1 -or -not (Test-RuleFiltersUnnarrowed -Entry $curArr[0])) {
                # Create-before-delete guarantees zero fail-open window when filters were narrowed/corrupted
                $op = 'RECREATE_FILTERS'
                $pendingChanges++
            } elseif (-not (Test-RuleAligned -Entry $curArr[0] -Target $t -WantRemoteKey $wantRemoteKey)) {
                $op = 'UPDATE_PROPS'
                $pendingChanges++
            } elseif (-not $OnlyIfChanged) {
                $op = 'REFRESH'
            }
        }
        $plan.Add([PSCustomObject]@{
            Target        = $t
            Exists        = $existsOnDisk
            WantRemoteKey = $wantRemoteKey
            Op            = $op
            Current       = $curArr
        })
    }
    $pendingChanges += $staleRules.Count

    $svc = Get-Service -Name 'CoworkVMService' -ErrorAction SilentlyContinue
    $needDisableSvc = ($DisableCoworkService -and $null -ne $svc -and ($svc.Status -ne 'Stopped' -or $svc.StartType -ne 'Disabled'))
    if ($needDisableSvc) { $pendingChanges++ }

    $hasGaps = (
        $missingTargets.Count -gt 0 -or
        $discoveryErrors.Count -gt 0 -or
        $enforcementIssues.Count -gt 0 -or
        $expectedActiveTargets.Count -eq 0
    )

    if ($DryRun) {
        $precheckOk = ($expectedActiveTargets.Count -gt 0 -and $discoveryErrors.Count -eq 0 -and $enforcementIssues.Count -eq 0 -and ($missingTargets.Count -eq 0 -or $AllowMissing))
        Write-Host ("=== DRY-RUN: Target Firewall Rules (Group={0}, OnlyIfChanged={1}, ActiveTargets={2}, PendingChanges={3}, MissingTargets={4}, DiscoveryErrors={5}, EnforcementIssues={6}, PRECHECK_OK={7}) ===" -f $RulePrefix, [bool]$OnlyIfChanged, $expectedActiveTargets.Count, $pendingChanges, $missingTargets.Count, $discoveryErrors.Count, $enforcementIssues.Count, $precheckOk) -ForegroundColor Cyan
        foreach ($item in $plan) {
            Write-Host ("  [{0,-16}] exists={1,-5} scope={2,-15} id={3} | {4} -> {5}" -f $item.Op, $item.Exists, $item.Target.Scope, $item.Target.RuleId, $item.Target.Name, $item.Target.Path)
        }
        Write-Host '=== DRY-RUN: Stale Rules to Remove ===' -ForegroundColor Yellow
        if ($staleRules.Count -eq 0) {
            Write-Host '  (none)'
        } else {
            foreach ($s in $staleRules) {
                Write-Host ("  [REMOVE] id={0} {1} ({2})" -f $s.RuleName, $s.Display, $s.Program)
            }
        }
        if ($missingTargets.Count -gt 0) {
            Write-Host '=== DRY-RUN: Missing Targets ===' -ForegroundColor Red
            foreach ($m in $missingTargets) { Write-Host "  [MISSING] $m" }
        }
        if ($discoveryErrors.Count -gt 0) {
            Write-Host '=== DRY-RUN: Discovery Errors ===' -ForegroundColor Red
            foreach ($e in $discoveryErrors) { Write-Host "  [ERROR] $e" }
        }
        if ($enforcementIssues.Count -gt 0) {
            Write-Host '=== DRY-RUN: Firewall Enforcement Issues ===' -ForegroundColor Red
            foreach ($ei in $enforcementIssues) { Write-Host "  [ENFORCE] $ei" }
        }
        if ($svc) {
            Write-Host ("=== DRY-RUN: CoworkVMService Status={0} StartType={1} (DisableFlag={2}) ===" -f $svc.Status, $svc.StartType, [bool]$DisableCoworkService)
        }
        if (-not $precheckOk) {
            throw "Dry-run precheck failed (ActiveTargets=$($expectedActiveTargets.Count), Missing=$($missingTargets.Count), DiscoveryErrors=$($discoveryErrors.Count), EnforcementIssues=$($enforcementIssues.Count))."
        }
        return
    }

    if ($expectedActiveTargets.Count -eq 0) {
        $zeroMsg = "Zero active firewall targets discovered (missing=$($missingTargets.Count), disc_err=$($discoveryErrors.Count)); refusing silent NOOP."
        Write-SyncLog -Level 'ERROR' -Message $zeroMsg -IsAdmin $isAdmin
        throw $zeroMsg
    }

    if ($OnlyIfChanged -and $pendingChanges -eq 0 -and -not $hasGaps) {
        # Verify effective ActiveStore alignment BEFORE returning NOOP (persistent-only parity is insufficient)
        $actCheck = Get-ActiveStoreGroupMap -GroupName $RulePrefix
        $activeAligned = $actCheck.Ok
        if ($activeAligned) {
            foreach ($t in $expectedActiveTargets) {
                if (-not $actCheck.Map.ContainsKey($t.RuleId)) { $activeAligned = $false; break }
                $aHits = $actCheck.Map[$t.RuleId].ToArray()
                $wantKey = Get-NormalizedAddressKey -Addresses $t.Remote
                if ($aHits.Count -ne 1 -or -not (Test-RuleAligned -Entry $aHits[0] -Target $t -WantRemoteKey $wantKey)) {
                    $activeAligned = $false
                    break
                }
            }
        }
        if ($activeAligned) {
            $msg = "all $($expectedActiveTargets.Count) targets aligned in PersistentStore and ActiveStore (0 drift, 0 stale, 0 missing)."
            Write-Host "NOOP: $msg" -ForegroundColor DarkGreen
            Write-SyncLog -Level 'NOOP' -Message $msg -IsAdmin $isAdmin
            return
        }
    }

    $changedSummary   = New-Object System.Collections.Generic.List[string]
    $swapTempRuleIds  = New-Object System.Collections.Generic.List[string]

    # Step A: Create/update ALL active rules FIRST
    foreach ($item in $plan) {
        $t = $item.Target
        switch ($item.Op) {
            'SKIP_MISSING' {
                Write-Warning "Missing binary, skipped: $($t.Path)"
            }
            'NOOP' {}
            'CREATE' {
                New-NetFirewallRule -Name $t.RuleId -DisplayName $t.Name -Group $t.Group -Direction Outbound -Action Block -Program $t.Path -RemoteAddress $t.Remote -Profile Any -Protocol Any -Description $t.Desc | Out-Null
                Write-Host "Created rule: $($t.Name) [$($t.RuleId)] -> $($t.Path)" -ForegroundColor Green
                $changedSummary.Add("CREATE:$($t.RuleId)")
            }
            'RECREATE_FILTERS' {
                # Create temporary full-coverage protection FIRST; keep it active until Step B confirms canonical rule in BOTH PersistentStore & ActiveStore
                $tmpId = "$($t.RuleId)-swap-" + ([Guid]::NewGuid().ToString('N').Substring(0, 6))
                New-NetFirewallRule -Name $tmpId -DisplayName "$($t.Name) (swap)" -Group $t.Group -Direction Outbound -Action Block -Program $t.Path -RemoteAddress $t.Remote -Profile Any -Protocol Any -Description $t.Desc | Out-Null
                $swapTempRuleIds.Add($tmpId)
                foreach ($old in $item.Current) {
                    Remove-NetFirewallRule -Name $old.RuleName -ErrorAction Stop
                }
                New-NetFirewallRule -Name $t.RuleId -DisplayName $t.Name -Group $t.Group -Direction Outbound -Action Block -Program $t.Path -RemoteAddress $t.Remote -Profile Any -Protocol Any -Description $t.Desc | Out-Null
                Write-Host "Recreated rule (reset narrowed filters): $($t.Name) [$($t.RuleId)]" -ForegroundColor Green
                $changedSummary.Add("RECREATE_FILTERS:$($t.RuleId)")
            }
            default {
                $cur = $item.Current
                $cur[0].Rule | Set-NetFirewallRule -NewDisplayName $t.Name -Enabled True -Direction Outbound -Action Block -Program $t.Path -RemoteAddress $t.Remote -Profile Any
                Write-Host "Updated rule ($($item.Op)): $($t.Name) [$($t.RuleId)]" -ForegroundColor Green
                if ($item.Op -ne 'REFRESH') {
                    $changedSummary.Add("$($item.Op):$($t.RuleId)")
                }
            }
        }
    }

    # Step B: Verify ALL expected active rules are aligned in PersistentStore & ActiveStore BEFORE retiring any stale rules
    $preRetireErrors = 0
    $prePersist = @{}
    foreach ($pr in @(Get-ManagedRulesStrict -GroupName $RulePrefix)) {
        $pe = Inspect-FirewallRuleFull -Rule $pr
        if (-not $prePersist.ContainsKey($pe.RuleName)) { $prePersist[$pe.RuleName] = New-Object System.Collections.Generic.List[object] }
        $prePersist[$pe.RuleName].Add($pe)
    }
    $preActive = Get-ActiveStoreGroupMap -GroupName $RulePrefix
    if (-not $preActive.Ok) {
        $enforcementIssues = @($enforcementIssues) + @("ActiveStorePreRetireError:$($preActive.Error)")
        $preRetireErrors++
    } else {
        foreach ($t in $expectedActiveTargets) {
            $wantKey = Get-NormalizedAddressKey -Addresses $t.Remote
            $pOk = ($prePersist.ContainsKey($t.RuleId) -and $prePersist[$t.RuleId].Count -eq 1 -and (Test-RuleAligned -Entry $prePersist[$t.RuleId][0] -Target $t -WantRemoteKey $wantKey))
            $aOk = ($preActive.Map.ContainsKey($t.RuleId) -and $preActive.Map[$t.RuleId].Count -eq 1 -and (Test-RuleAligned -Entry $preActive.Map[$t.RuleId][0] -Target $t -WantRemoteKey $wantKey))
            if (-not ($pOk -and $aOk)) { $preRetireErrors++ }
        }
    }

    # Step C: Retire temporary swap rules & stale owned rules ONLY AFTER Step B confirms every active rule in PersistentStore & ActiveStore
    if ($preRetireErrors -eq 0) {
        foreach ($tmpId in $swapTempRuleIds) {
            Remove-NetFirewallRule -Name $tmpId -ErrorAction Stop
        }
        foreach ($s in $staleRules) {
            Remove-NetFirewallRule -Name $s.RuleName -ErrorAction Stop
            Write-Host "Removed stale rule: $($s.Display) [$($s.RuleName)]" -ForegroundColor Yellow
            $changedSummary.Add("REMOVE:$($s.RuleName)")
        }
    } elseif ($staleRules.Count -gt 0 -or $swapTempRuleIds.Count -gt 0) {
        Write-Warning "Keeping $($swapTempRuleIds.Count) temporary protection rule(s) and $($staleRules.Count) stale rule(s) because $preRetireErrors active target rule(s) failed pre-retirement verification."
    }

    if ($needDisableSvc) {
        if ($svc.Status -ne 'Stopped') {
            Stop-Service -Name 'CoworkVMService' -Force -ErrorAction Stop
            $svcWaitDeadline = (Get-Date).AddSeconds(10)
            do {
                Start-Sleep -Milliseconds 300
                $svc.Refresh()
            } while ($svc.Status -ne 'Stopped' -and (Get-Date) -lt $svcWaitDeadline)
        }
        Set-Service -Name 'CoworkVMService' -StartupType Disabled -ErrorAction Stop
        $svcAfter = Get-Service -Name 'CoworkVMService' -ErrorAction Stop
        if ($svcAfter.Status -ne 'Stopped' -or $svcAfter.StartType -ne 'Disabled') {
            throw "Failed to confirm CoworkVMService stopped/disabled (Status=$($svcAfter.Status), StartType=$($svcAfter.StartType))."
        }
        Write-Host "Disabled CoworkVMService: Status=$($svcAfter.Status), StartType=$($svcAfter.StartType)" -ForegroundColor Green
        $changedSummary.Add('DISABLE_SVC:CoworkVMService')
    } elseif ($svc -and -not $OnlyIfChanged) {
        Write-Host "CoworkVMService kept unchanged (Status=$($svc.Status), StartType=$($svc.StartType)); cowork-svc.exe outbound is firewall-locked. Pass -DisableCoworkService to disable." -ForegroundColor DarkCyan
    }

    # Step C: Strict post-write verification sharing exact Test-RuleAligned + ActiveStore/Profile check
    $afterManaged = @(Get-ManagedRulesStrict -GroupName $RulePrefix)
    $afterById = @{}
    $summary = New-Object System.Collections.Generic.List[object]
    $brokenFile = 0; $disabled = 0; $narrowed = 0

    foreach ($r in $afterManaged) {
        $entry = Inspect-FirewallRuleFull -Rule $r
        $exists = [bool]($entry.Program -and (Test-Path -LiteralPath $entry.Program -PathType Leaf))
        $isNarrow = -not (Test-RuleFiltersUnnarrowed -Entry $entry)
        if (-not $exists) { $brokenFile++ }
        if ($entry.Enabled -ne 'True' -or $entry.Action -ne 'Block' -or $entry.Direction -ne 'Outbound' -or $entry.Profile -ne 'Any') { $disabled++ }
        if ($isNarrow) { $narrowed++ }

        $summary.Add($entry)
        if (-not $afterById.ContainsKey($entry.RuleName)) {
            $afterById[$entry.RuleName] = New-Object System.Collections.Generic.List[object]
        }
        $afterById[$entry.RuleName].Add($entry)
    }

    $missingExpected = 0; $duplicates = 0; $mismatched = 0
    foreach ($t in $expectedActiveTargets) {
        if (-not $afterById.ContainsKey($t.RuleId)) {
            $missingExpected++
            continue
        }
        $hits = $afterById[$t.RuleId].ToArray()
        if ($hits.Count -gt 1) { $duplicates += ($hits.Count - 1) }
        $wantKey = Get-NormalizedAddressKey -Addresses $t.Remote
        if (-not (Test-RuleAligned -Entry $hits[0] -Target $t -WantRemoteKey $wantKey)) {
            $mismatched++
        }
    }

    # Verify effective ActiveStore full-filter alignment (not just rule ID existence)
    $activeStoreMissing = 0
    $postActive = Get-ActiveStoreGroupMap -GroupName $RulePrefix
    if (-not $postActive.Ok) {
        $enforcementIssues = @($enforcementIssues) + @("ActiveStoreQueryError:$($postActive.Error)")
    } else {
        foreach ($t in $expectedActiveTargets) {
            if (-not $postActive.Map.ContainsKey($t.RuleId)) { $activeStoreMissing++; continue }
            $aHits = $postActive.Map[$t.RuleId].ToArray()
            $wantKey = Get-NormalizedAddressKey -Addresses $t.Remote
            if ($aHits.Count -ne 1 -or -not (Test-RuleAligned -Entry $aHits[0] -Target $t -WantRemoteKey $wantKey)) {
                $activeStoreMissing++
            }
        }
    }

    if (-not $OnlyIfChanged) {
        Write-Host "`n=== Current $RulePrefix Rules (Group=$RulePrefix) ===" -ForegroundColor Cyan
        $summary.ToArray() | Select-Object RuleName, Display, Enabled, Action, Profile, Program | Sort-Object Display | Format-Table -AutoSize
    }

    $verifyLine = "VERIFY: TOTAL=$($summary.Count) EXPECTED=$($expectedActiveTargets.Count) MISSING_FILE=$brokenFile MISSING_RULE=$missingExpected ACTIVE_MISSING=$activeStoreMissing DISABLED=$disabled NARROWED=$narrowed DUP=$duplicates MISMATCH=$mismatched SKIP_TARGET=$($missingTargets.Count) DISC_ERR=$($discoveryErrors.Count) ENFORCE_ERR=$($enforcementIssues.Count)"
    $hardFailure = (
        $brokenFile -gt 0 -or $missingExpected -gt 0 -or $activeStoreMissing -gt 0 -or
        $disabled -gt 0 -or $narrowed -gt 0 -or $duplicates -gt 0 -or $mismatched -gt 0 -or
        $discoveryErrors.Count -gt 0 -or $enforcementIssues.Count -gt 0 -or
        ($missingTargets.Count -gt 0 -and -not $AllowMissing)
    )
    Write-Host $verifyLine -ForegroundColor $(if (-not $hardFailure) { 'Green' } else { 'Red' })

    if ($hardFailure) {
        $details = New-Object System.Collections.Generic.List[string]
        if ($changedSummary.Count -gt 0)    { $details.Add('applied=' + ($changedSummary -join '; ')) }
        if ($missingTargets.Count -gt 0)    { $details.Add('missing=' + ($missingTargets -join '; ')) }
        if ($discoveryErrors.Count -gt 0)   { $details.Add('disc_err=' + ($discoveryErrors -join '; ')) }
        if ($enforcementIssues.Count -gt 0) { $details.Add('enforce=' + ($enforcementIssues -join '; ')) }
        $failMsg = if ($details.Count -gt 0) { "$verifyLine | $($details -join ' | ')" } else { $verifyLine }
        Write-SyncLog -Level 'ERROR' -Message $failMsg -IsAdmin $isAdmin
        throw "Firewall verification failed: $failMsg"
    }

    if ($missingTargets.Count -gt 0 -and $AllowMissing) {
        $warnMsg = "$verifyLine | missing(allowed)=" + ($missingTargets -join '; ')
        Write-SyncLog -Level 'WARN' -Message $warnMsg -IsAdmin $isAdmin
    } elseif ($changedSummary.Count -gt 0) {
        Write-SyncLog -Level 'CHANGED' -Message ("$verifyLine | " + ($changedSummary -join '; ')) -IsAdmin $isAdmin
    } else {
        Write-SyncLog -Level 'OK' -Message $verifyLine -IsAdmin $isAdmin
    }
} catch {
    $msg = $_.Exception.Message
    if ($msg -notlike 'Firewall verification failed:*' -and $msg -notlike 'Zero active firewall targets*' -and $msg -notlike 'Dry-run precheck failed*') {
        Write-SyncLog -Level 'ERROR' -Message $msg -IsAdmin $isAdmin
    }
    throw
} finally {
    if ($syncMutex) {
        if ($syncMutexHeld) {
            try { $syncMutex.ReleaseMutex() } catch {}
        }
        $syncMutex.Dispose()
    }
}
