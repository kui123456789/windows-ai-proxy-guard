[CmdletBinding()]
param(
    [string]$TaskName = 'AiProxyGuard-Firewall-AutoSync',
    [string]$RulePrefix = 'AiProxyGuard',
    [string]$DeployDir = '',
    [string]$UserHome = $env:USERPROFILE,
    [string]$TargetsJson = '',
    [string]$NpmGlobalDir = '',
    [ValidateRange(1, 24)]
    [int]$IntervalHours = 6,
    [switch]$SkipClaudeDesktop,
    [switch]$SkipClaudeCli,
    [switch]$SkipClaudeEmbeddedCode,
    [switch]$SkipClaudeNpmSdk,
    [switch]$RequireClaudeCli,
    [switch]$AllowLanForClaudeSsh,
    [switch]$DisableCoworkService,
    [switch]$AllowMissing,
    [switch]$Uninstall,
    [switch]$ForceCleanDir,
    [switch]$KeepLogs,
    [switch]$Status,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

# Pure-ASCII Windows PowerShell 5.1+ / 7+ installer for AiProxyGuard SYSTEM auto-sync task.
# Security guarantees:
# - Restricts deployment to a dedicated direct child directory under %ProgramData% and verifies
#   the entire ancestor chain (no reparse points, no unprivileged replace/delete rights on parent).
# - Writes a strict install manifest binding task URI, principal, executable, exact -File arg,
#   and managed files; refuses to take over foreign non-empty directories and only removes
#   manifest-listed files on uninstall.
# - Parses source script in memory and validates -TargetsJson strictly BEFORE mutating disk;
#   rolls back prior deployment and task XML automatically if deployment or SELF_TEST fails.
# - Emits XSD-compliant Task Scheduler 1.2 XML (<Subscription> BEFORE <Delay> in EventTrigger).

$taskPath      = '\'
$taskAuthor    = 'AiProxyGuard'
$sourceScript  = Join-Path $PSScriptRoot 'sync-ai-firewall-lock.ps1'
$psExe         = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$appxLogName   = 'Microsoft-Windows-AppXDeploymentServer/Operational'
$appxXPath     = "*[System[Provider[@Name='Microsoft-Windows-AppXDeployment-Server'] and EventID=400]]"

$allowedSids   = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-545')
$ownerSids     = @('S-1-5-18', 'S-1-5-32-544')

function Test-IsAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-IsReparsePoint {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Assert-ValidTaskName {
    param([string]$Name)
    if ($Name -notmatch '^[A-Za-z0-9._-]{1,80}$') {
        throw "Invalid TaskName '$Name'. Allowed: 1-80 chars matching [A-Za-z0-9._-]."
    }
}

function Assert-ValidRulePrefix {
    param([string]$Prefix)
    if ($Prefix -notmatch '^[A-Za-z0-9._-]{1,40}$') {
        throw "Invalid RulePrefix '$Prefix'. Allowed: 1-40 chars matching [A-Za-z0-9._-]."
    }
}

function Assert-TrustedAncestorChain {
    param([string]$TargetDir)
    $programDataRoot = [System.IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
    if ($programDataRoot.StartsWith('\\') -or $programDataRoot -notmatch '^[A-Za-z]:\\') {
        throw "Security check failed: ProgramData root is not a local absolute path: $programDataRoot"
    }
    if (-not (Test-Path -LiteralPath $programDataRoot -PathType Container)) {
        throw "ProgramData root does not exist: $programDataRoot"
    }

    # Walk EVERY ancestor from drive root down to TargetDir:
    # - zero reparse points anywhere along the chain
    # - allowlist-only owner and parent-delete/ACL-change rights on EVERY existing ancestor above TargetDir
    $trustedParentSids = @(
        'S-1-5-18',                                                           # SYSTEM
        'S-1-5-32-544',                                                       # Administrators
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',     # TrustedInstaller
        'S-1-3-0'                                                             # CREATOR OWNER
    )
    $dangerousParentMask = (
        [int][System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [int][System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [int][System.Security.AccessControl.FileSystemRights]::TakeOwnership
    )

    $driveRoot = [System.IO.Path]::GetPathRoot($TargetDir)
    $relFromDrive = $TargetDir.Substring($driveRoot.Length).TrimStart('\')
    $ancestorsToCheck = New-Object System.Collections.Generic.List[string]
    $ancestorsToCheck.Add($driveRoot)
    $cur = $driveRoot.TrimEnd('\')
    foreach ($seg in $relFromDrive.Split('\')) {
        $cur = "$cur\$seg"
        $ancestorsToCheck.Add($cur)
    }

    for ($ai = 0; $ai -lt $ancestorsToCheck.Count; $ai++) {
        $ap = $ancestorsToCheck[$ai]
        $isLeafTarget = ($ai -eq ($ancestorsToCheck.Count - 1))
        if (-not (Test-Path -LiteralPath $ap)) { continue }
        if (Test-IsReparsePoint -Path $ap) {
            throw "Security check failed: ancestor/deploy path is a reparse point: $ap"
        }
        if (-not $isLeafTarget) {
            $ancAcl = Get-Acl -LiteralPath $ap -ErrorAction Stop
            $ancOwner = $ancAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if ($trustedParentSids -notcontains $ancOwner) {
                throw "Security check failed: unexpected ancestor owner SID $ancOwner on $ap."
            }
            foreach ($ace in $ancAcl.Access) {
                if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
                if ($trustedParentSids -notcontains $sid) {
                    if (([int]$ace.FileSystemRights -band $dangerousParentMask) -ne 0) {
                        throw "Security check failed: non-admin principal $sid holds child-delete/ACL rights on ancestor $ap."
                    }
                }
            }
        }
    }
}

function Assert-ValidDeployDir {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '["<>|\*\?\x00-\x1f]') {
        throw "Invalid DeployDir path: '$Path'."
    }
    if ($Path.StartsWith('\\') -or $Path -notmatch '^[A-Za-z]:\\') {
        throw "DeployDir must be a local absolute drive path: '$Path'."
    }
    if ($Path -match '(^|\\)\.\.(\\|$)') {
        throw "DeployDir cannot contain parent traversal '..': '$Path'."
    }
    $norm = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    $programDataRoot = [System.IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
    $expectedPrefix = $programDataRoot + '\'
    if (-not $norm.StartsWith($expectedPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Security policy: DeployDir must be a dedicated subdirectory under '$programDataRoot' (got '$norm') so SYSTEM never executes scripts from a user-controllable ancestor tree."
    }
    $rel = $norm.Substring($expectedPrefix.Length)
    if ([string]::IsNullOrWhiteSpace($rel) -or $rel -match '\\') {
        throw "Security policy: DeployDir must be a single dedicated child directory directly under '$programDataRoot' (e.g., '$programDataRoot\AiProxyGuard'), got '$norm'."
    }
    if ($rel -notmatch '^[A-Za-z0-9._-]{1,80}$') {
        throw "Invalid DeployDir leaf name '$rel'. Allowed: [A-Za-z0-9._-]{1,80}."
    }
    Assert-TrustedAncestorChain -TargetDir $norm
    return $norm
}

function Assert-ValidUserHome {
    param([string]$Path, [bool]$MustExist = $true)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '["<>|\*\?\x00-\x1f]') {
        throw "Invalid UserHome path: '$Path'."
    }
    if ($Path.StartsWith('\\') -or $Path -notmatch '^[A-Za-z]:\\') {
        throw "UserHome must be a local absolute drive path: '$Path'."
    }
    $norm = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($norm -match '^[A-Za-z]:$') {
        throw "UserHome cannot be a drive root (prevents trailing backslash quote ambiguity): '$Path'."
    }
    if ($MustExist -and -not (Test-Path -LiteralPath $norm -PathType Container)) {
        throw "UserHome directory does not exist: '$norm'."
    }
    return $norm
}

function Assert-ValidNpmGlobalDir {
    param([string]$Path, [string]$TargetUserHome)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $homeTrim = $TargetUserHome.TrimEnd('\')
    $expanded = [regex]::Replace($Path, '%USERPROFILE%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $homeTrim }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $expanded = [regex]::Replace($expanded, '%LOCALAPPDATA%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) (Join-Path $homeTrim 'AppData\Local') }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $expanded = [regex]::Replace($expanded, '%APPDATA%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) (Join-Path $homeTrim 'AppData\Roaming') }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($expanded -match '["<>|\*\?\x00-\x1f]' -or $expanded.StartsWith('\\') -or $expanded -notmatch '^[A-Za-z]:\\' -or $expanded -match '(^|\\)\.\.(\\|$)') {
        throw "Invalid NpmGlobalDir path: '$Path'."
    }
    $norm = [System.IO.Path]::GetFullPath($expanded).TrimEnd('\')
    if ($norm -match '^[A-Za-z]:$') {
        throw "NpmGlobalDir cannot be a drive root: '$Path'."
    }
    if (-not (Test-Path -LiteralPath $norm -PathType Container)) {
        throw "NpmGlobalDir directory does not exist: '$norm'."
    }
    $drv = [System.IO.Path]::GetPathRoot($norm)
    $walk = $drv.TrimEnd('\')
    foreach ($seg in ($norm.Substring($drv.Length).Split('\') | Where-Object { $_ })) {
        $walk = "$walk\$seg"
        if (Test-IsReparsePoint -Path $walk) {
            throw "Refusing reparse point in NpmGlobalDir chain: '$walk'."
        }
    }
    return $norm
}

function Get-BytesSha256 {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToUpperInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Escape-XmlText {
    param([string]$Text)
    return [System.Security.SecurityElement]::Escape($Text)
}

function Quote-WinArg {
    param([string]$Value)
    # Standard Windows CommandLineToArgvW quoting (safe even if trailing backslashes existed)
    if ($Value -notmatch '[\s"]') { return $Value }
    $escaped = [regex]::Replace($Value, '(\\+)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function Get-RootTaskStrict {
    param([string]$Name)
    try {
        $t = Get-ScheduledTask -TaskPath $taskPath -TaskName $Name -ErrorAction Stop
        return [PSCustomObject]@{ Found = $true; Task = $t; Error = $null; AccessDenied = $false }
    } catch {
        $msg = [string]$_.Exception.Message
        $fid = [string]$_.FullyQualifiedErrorId
        if ($fid -match 'CmdletizationQuery_NotFound' -or $msg -match 'No (matching )?MSFT_ScheduledTask objects found|cannot find the file|0x80070002') {
            return [PSCustomObject]@{ Found = $false; Task = $null; Error = $null; AccessDenied = $false }
        }
        $denied = ($msg -match 'Access is denied|0x80070005')
        return [PSCustomObject]@{ Found = $false; Task = $null; Error = $msg; AccessDenied = $denied }
    }
}

function Test-TaskMatchesBinding {
    param(
        [object]$Task,
        [string]$ExpectedExe,
        [string]$ExpectedDeployScript
    )
    if ($null -eq $Task) { return $false }
    $principalOk = ($null -ne $Task.Principal -and ([string]$Task.Principal.UserId -in @('S-1-5-18', 'SYSTEM', 'NT AUTHORITY\SYSTEM')))
    $authorOk    = ([string]$Task.Author -eq $taskAuthor)
    $actionOk    = $false
    $escPath     = [regex]::Escape($ExpectedDeployScript)
    # Require ONLY standard powershell.exe flags before the FIRST -File <ExpectedDeployScript> so another script cannot smuggle -File in its own args
    $fileArgRe   = "(?i)^\s*(?:-(?:NoProfile|NonInteractive|NoLogo|Sta|Mta)\s+|-(?:WindowStyle|ExecutionPolicy)\s+[A-Za-z]+\s+)*-File\s+(?:`"$escPath`"|$escPath)(?:\s|$)"
    foreach ($act in @($Task.Actions)) {
        if (-not $act.Execute -or -not $act.Arguments) { continue }
        $exeMatch = ($act.Execute -ieq $ExpectedExe)
        if ($exeMatch -and ($act.Arguments -match $fileArgRe)) {
            $actionOk = $true
            break
        }
    }
    return ($principalOk -and $authorOk -and $actionOk)
}

function Get-AllOtherTasksUsingDeployDir {
    param([string]$ExcludePath, [string]$ExcludeName, [string]$TargetDeployDir)
    $others = New-Object System.Collections.Generic.List[string]
    # Inspect ALL task folders and ALL action fields (Execute, Arguments, WorkingDirectory)
    $all = @(Get-ScheduledTask -ErrorAction Stop)
    $dirNorm = $TargetDeployDir.TrimEnd('\')
    $prefixCheck = $dirNorm + '\'
    foreach ($t in $all) {
        if ($t.TaskPath -ieq $ExcludePath -and $t.TaskName -ieq $ExcludeName) { continue }
        foreach ($act in @($t.Actions)) {
            $refs = $false
            foreach ($field in @([string]$act.Execute, [string]$act.Arguments, [string]$act.WorkingDirectory)) {
                if ([string]::IsNullOrWhiteSpace($field)) { continue }
                if ($field.IndexOf($prefixCheck, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or $field.Trim('"').TrimEnd('\') -ieq $dirNorm) {
                    $refs = $true
                    break
                }
            }
            if ($refs) {
                $others.Add("$($t.TaskPath)$($t.TaskName)")
                break
            }
        }
    }
    return $others.ToArray()
}

function Assert-StrictAcl {
    param([string]$Path, [string]$Label, [bool]$IsDirectory = $false)
    if (Test-IsReparsePoint -Path $Path) {
        throw "Security check failed ($Label): path is a reparse point: $Path"
    }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($ownerSids -notcontains $ownerSid) {
        throw "Security check failed ($Label): unexpected owner SID $ownerSid on $Path (expected SYSTEM or Administrators)."
    }
    if ($IsDirectory -and -not $acl.AreAccessRulesProtected) {
        throw "Security check failed ($Label): directory DACL inheritance protection is not enabled on $Path."
    }

    $seenFull = New-Object 'System.Collections.Generic.HashSet[string]'
    $seenUsersRx = $false
    $forbiddenUserMask = (
        [int][System.Security.AccessControl.FileSystemRights]::Write -bor
        [int][System.Security.AccessControl.FileSystemRights]::Delete -bor
        [int][System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [int][System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [int][System.Security.AccessControl.FileSystemRights]::TakeOwnership
    )
    $wantDirInherit = ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)

    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            throw "Security check failed ($Label): unexpected Deny ACE on $Path for $($ace.IdentityReference)."
        }
        $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($allowedSids -notcontains $sid) {
            throw "Security check failed ($Label): unexpected principal SID $sid ($($ace.IdentityReference)) on $Path."
        }
        if ($IsDirectory -and $ace.InheritanceFlags -ne $wantDirInherit) {
            throw "Security check failed ($Label): unexpected inheritance flags ($($ace.InheritanceFlags)) for $sid on $Path."
        }
        $rightsInt = [int]$ace.FileSystemRights
        if ($sid -eq 'S-1-5-18' -or $sid -eq 'S-1-5-32-544') {
            if (($rightsInt -band [int][System.Security.AccessControl.FileSystemRights]::FullControl) -eq [int][System.Security.AccessControl.FileSystemRights]::FullControl) {
                [void]$seenFull.Add($sid)
            }
        } elseif ($sid -eq 'S-1-5-32-545') {
            if (($rightsInt -band $forbiddenUserMask) -ne 0) {
                throw "Security check failed ($Label): Users (S-1-5-32-545) has forbidden write/delete/admin bit ($($ace.FileSystemRights)) on $Path."
            }
            $rxMask = [int][System.Security.AccessControl.FileSystemRights]::ReadAndExecute
            if (($rightsInt -band $rxMask) -eq $rxMask) {
                $seenUsersRx = $true
            }
        }
    }

    if (-not $seenFull.Contains('S-1-5-18') -or -not $seenFull.Contains('S-1-5-32-544') -or -not $seenUsersRx) {
        throw "Security check failed ($Label): missing required ACEs on $Path (SYSTEM_F=$($seenFull.Contains('S-1-5-18')), ADMINS_F=$($seenFull.Contains('S-1-5-32-544')), USERS_RX=$seenUsersRx)."
    }
}

function Set-PurgedStrictDirectoryAcl {
    param([string]$Path)
    if (Test-IsReparsePoint -Path $Path) {
        throw "Refusing to modify ACL on reparse point: $Path"
    }
    $sidSystem = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $sidUsers  = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
    $inherit   = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop      = [System.Security.AccessControl.PropagationFlags]::None
    $allow     = [System.Security.AccessControl.AccessControlType]::Allow

    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetOwner($sidAdmins)
    $sec.SetAccessRuleProtection($true, $false)
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, $allow)))
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, $allow)))
    $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers,  [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, $inherit, $prop, $allow)))
    Set-Acl -LiteralPath $Path -AclObject $sec -ErrorAction Stop
}

function Recover-ChildFileAcl {
    param([string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath)) { return }
    if (Test-IsReparsePoint -Path $FilePath) {
        throw "Refusing to reset ACL on reparse point: $FilePath"
    }
    $r1 = & icacls.exe $FilePath /reset 2>&1
    if ($LASTEXITCODE -ne 0) {
        $to = & takeown.exe /F $FilePath /A 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "takeown failed on ${FilePath} (exit=$LASTEXITCODE): $($to -join ' ')"
        }
        $r2 = & icacls.exe $FilePath /reset 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "icacls /reset failed on ${FilePath} after takeown (exit=$LASTEXITCODE): $($r2 -join ' ')"
        }
    }
}

function Deploy-HardenedFile {
    param(
        [byte[]]$Bytes,
        [string]$ExpectedHash,
        [string]$DestPath,
        [string]$TempPrefix,
        [string]$Label
    )
    $dir = Split-Path -Path $DestPath -Parent
    $tmp = Join-Path $dir ("{0}.{1}.tmp" -f $TempPrefix, ([Guid]::NewGuid().ToString('N')))
    [System.IO.File]::WriteAllBytes($tmp, $Bytes)
    try {
        if (Test-IsReparsePoint -Path $tmp) {
            throw "Temp deploy file unexpectedly became a reparse point: $tmp"
        }
        Move-Item -LiteralPath $tmp -Destination $DestPath -Force -ErrorAction Stop
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }

    $resetOut = & icacls.exe $DestPath /reset 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "icacls /reset failed on ${DestPath} (exit=$LASTEXITCODE): $($resetOut -join ' ')"
    }
    $fileAcl = Get-Acl -LiteralPath $DestPath -ErrorAction Stop
    $fileOwnerSid = $fileAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($ownerSids -notcontains $fileOwnerSid) {
        $fileAcl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
        Set-Acl -LiteralPath $DestPath -AclObject $fileAcl -ErrorAction Stop
    }

    Assert-StrictAcl -Path $DestPath -Label $Label -IsDirectory $false
    $depHash = (Get-FileHash -LiteralPath $DestPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($depHash -ine $ExpectedHash) {
        throw "Post-deploy SHA256 mismatch on ${DestPath}! expected=$ExpectedHash got=$depHash"
    }
    return $depHash
}

function Assert-TargetsJsonStrict {
    param([byte[]]$Bytes, [string]$TargetUserHome)
    $txt = [System.Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xFEFF)
    $obj = $txt | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $obj -or $null -eq $obj.PSObject.Properties['targets'] -or $obj.targets -isnot [System.Array]) {
        throw "TargetsJson must contain a JSON array property named 'targets'."
    }
    foreach ($e in @($obj.targets)) {
        $kind = [string]$e.kind
        $scope = if ($null -ne $e.scope -and [string]$e.scope -ne '') { [string]$e.scope } else { 'strict-loopback' }
        if ($scope -notin @('strict-loopback', 'public-block')) {
            throw "Invalid scope '$scope' in TargetsJson."
        }
        if ($null -ne $e.PSObject.Properties['optional'] -and $e.optional -isnot [bool]) {
            throw "Field 'optional' in TargetsJson must be a JSON boolean (true/false)."
        }
        $homeTrim = $TargetUserHome.TrimEnd('\')
        $expand = {
            param([string]$t)
            $o = [regex]::Replace($t, '%USERPROFILE%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $homeTrim }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            $o = [regex]::Replace($o, '%LOCALAPPDATA%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) (Join-Path $homeTrim 'AppData\Local') }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            $o = [regex]::Replace($o, '%APPDATA%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) (Join-Path $homeTrim 'AppData\Roaming') }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            $o = [regex]::Replace($o, '%ProgramFiles\(x86\)%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) ${env:ProgramFiles(x86)} }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            $o = [regex]::Replace($o, '%ProgramFiles%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $env:ProgramFiles }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            $o = [regex]::Replace($o, '%ProgramData%', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $env:ProgramData }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            return $o
        }
        switch ($kind) {
            'static' {
                $nm = [string]$e.name
                if ([string]::IsNullOrWhiteSpace($nm) -or $nm.Length -gt 80 -or $nm -match '[\*\?\[\]<>|"\x00-\x1f]') { throw "Invalid target.name '$nm'." }
                $p = & $expand ([string]$e.path)
                if ([string]::IsNullOrWhiteSpace($p) -or $p.StartsWith('\\') -or $p -notmatch '^[A-Za-z]:\\' -or $p -match '(^|\\)\.\.(\\|$)') { throw "Invalid static path '$p'." }
            }
            'junction-binary' {
                $nm = [string]$e.name
                if ([string]::IsNullOrWhiteSpace($nm) -or $nm.Length -gt 80 -or $nm -match '[\*\?\[\]<>|"\x00-\x1f]') { throw "Invalid target.name '$nm'." }
                $jd = & $expand ([string]$e.junctionDir)
                $re = [string]$e.relativeExe
                if ([string]::IsNullOrWhiteSpace($jd) -or $jd.StartsWith('\\') -or $jd -notmatch '^[A-Za-z]:\\' -or $jd -match '(^|\\)\.\.(\\|$)') { throw "Invalid junctionDir '$jd'." }
                if ([string]::IsNullOrWhiteSpace($re) -or [System.IO.Path]::IsPathRooted($re) -or $re -match '(^|[\\/])\.\.([\\/]|$)') { throw "Invalid relativeExe '$re'." }
            }
            'dynamic-glob' {
                $np = [string]$e.namePrefix
                if ([string]::IsNullOrWhiteSpace($np) -or $np.Length -gt 80 -or $np -match '[\*\?\[\]<>|"\x00-\x1f]') { throw "Invalid target.namePrefix '$np'." }
                $rd = & $expand ([string]$e.rootDir)
                $fl = [string]$e.filter
                if ([string]::IsNullOrWhiteSpace($rd) -or $rd.StartsWith('\\') -or $rd -notmatch '^[A-Za-z]:\\' -or $rd -match '(^|\\)\.\.(\\|$)') { throw "Invalid rootDir '$rd'." }
                if ([string]::IsNullOrWhiteSpace($fl) -or $fl -match '[\\/:"<>|\x00-\x1f]') { throw "Invalid filter '$fl'." }
            }
            default {
                throw "Unsupported target kind '$kind' in TargetsJson."
            }
        }
    }
}

function Test-AppxXPathStrict {
    param([string]$LogName, [string]$XPath)
    try {
        $ev = Get-WinEvent -LogName $LogName -FilterXPath $XPath -MaxEvents 1 -ErrorAction Stop
        return [PSCustomObject]@{ Valid = $true; HasSample = ($null -ne $ev); SampleTime = $(if ($ev) { $ev.TimeCreated } else { $null }); Error = $null }
    } catch {
        $msg = [string]$_.Exception.Message
        if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $msg -match 'No events were found') {
            return [PSCustomObject]@{ Valid = $true; HasSample = $false; SampleTime = $null; Error = $null }
        }
        return [PSCustomObject]@{ Valid = $false; HasSample = $false; SampleTime = $null; Error = $msg }
    }
}

function Build-TaskXml {
    param(
        [string]$Name,
        [string]$Prefix,
        [string]$ExePath,
        [string]$Arguments,
        [int]$Hours,
        [bool]$IncludeEventTrigger
    )
    $startBoundary = (Get-Date).AddMinutes(5).ToString('yyyy-MM-ddTHH:mm:ss')
    $escName   = Escape-XmlText $Name
    $escPrefix = Escape-XmlText $Prefix
    $escExe    = Escape-XmlText $ExePath
    $escArgs   = Escape-XmlText $Arguments

    $eventTriggerXml = ''
    if ($IncludeEventTrigger) {
        $subRaw = "<QueryList><Query Id=`"0`" Path=`"$appxLogName`"><Select Path=`"$appxLogName`">$appxXPath</Select></Query></QueryList>"
        $escSub = Escape-XmlText $subRaw
        # Task Scheduler 1.2 XSD eventTriggerType requires <Subscription> BEFORE <Delay>
        $eventTriggerXml = @"
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>$escSub</Subscription>
      <Delay>PT10S</Delay>
    </EventTrigger>
"@
    }

    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>$taskAuthor</Author>
    <Description>Auto-sync $escPrefix outbound fail-closed firewall rules when MSIX/Store Claude Desktop or managed AI apps update.</Description>
    <URI>\$escName</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>PT30S</Delay>
    </LogonTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>PT${Hours}H</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>$startBoundary</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
$eventTriggerXml  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$escExe</Command>
      <Arguments>$escArgs</Arguments>
    </Exec>
  </Actions>
</Task>
"@
}

function Read-ManifestSafe {
    param([string]$ManifestPath)
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { return $null }
    if (Test-IsReparsePoint -Path $ManifestPath) { throw "Manifest is a reparse point: $ManifestPath" }
    return (Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
}

# Validate mode combinations & parameter inputs
if ($Status -and ($Uninstall -or $DryRun)) {
    throw '-Status cannot be combined with -Uninstall or -DryRun.'
}
Assert-ValidTaskName -Name $TaskName
Assert-ValidRulePrefix -Prefix $RulePrefix

# Isolate per-task deploy directory by default when custom -TaskName is used
if ([string]::IsNullOrWhiteSpace($DeployDir)) {
    if ($TaskName -ieq 'AiProxyGuard-Firewall-AutoSync') {
        $DeployDir = Join-Path $env:ProgramData 'AiProxyGuard'
    } else {
        $DeployDir = Join-Path $env:ProgramData ("AiProxyGuard-" + $TaskName)
    }
}
$DeployDir     = Assert-ValidDeployDir -Path $DeployDir
$deployScript  = Join-Path $DeployDir 'sync-ai-firewall-lock.ps1'
$deployTargets = Join-Path $DeployDir 'targets.json'
$manifestFile  = Join-Path $DeployDir 'manifest.json'
$logFile       = Join-Path $DeployDir 'sync.log'
$isAdmin       = Test-IsAdministrator

if ($Status) {
    $statusProblems = 0
    Write-Host "=== Scheduled Task Status: \$TaskName ===" -ForegroundColor Cyan
    $q = Get-RootTaskStrict -Name $TaskName
    $taskBound = $false
    $taskUsesTargets = $false
    if ($q.Error) {
        if (-not $isAdmin) {
            Write-Host '  TASK: UNREADABLE_OR_NOT_INSTALLED (non-admin shell cannot inspect SYSTEM-owned tasks; run elevated to confirm)' -ForegroundColor Yellow
        } else {
            Write-Host ("  TASK: QUERY_ERROR ({0})" -f $q.Error) -ForegroundColor Red
            $statusProblems++
        }
    } elseif (-not $q.Found) {
        if (-not $isAdmin) {
            Write-Host '  TASK: UNREADABLE_OR_NOT_INSTALLED (non-admin shell cannot inspect SYSTEM-owned tasks; run elevated to confirm)' -ForegroundColor Yellow
        } else {
            Write-Host '  TASK: NOT_INSTALLED' -ForegroundColor Yellow
        }
    } else {
        $info = Get-ScheduledTaskInfo -TaskPath $taskPath -TaskName $TaskName -ErrorAction Stop
        $taskBound = Test-TaskMatchesBinding -Task $q.Task -ExpectedExe $psExe -ExpectedDeployScript $deployScript
        foreach ($act in @($q.Task.Actions)) {
            if ($act.Arguments -and $act.Arguments.IndexOf('-TargetsJson', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $taskUsesTargets = $true
            }
        }
        $trigCount = @($q.Task.Triggers).Count
        Write-Host ("  STATE={0} BOUND_OK={1} TRIGGERS={2} LAST_RUN={3} LAST_RESULT={4} NEXT_RUN={5}" -f $q.Task.State, $taskBound, $trigCount, $info.LastRunTime, $info.LastTaskResult, $info.NextRunTime)
        if (-not $taskBound -or $info.LastTaskResult -ne 0) { $statusProblems++ }
        if ($trigCount -lt 3) { Write-Host "  [WARN] Expected 3 triggers (Logon + Periodic + AppX Event400), found $trigCount." -ForegroundColor Yellow }
    }

    $depExists = Test-Path -LiteralPath $deployScript -PathType Leaf
    $man = $null
    try { $man = Read-ManifestSafe -ManifestPath $manifestFile } catch { Write-Host "  MANIFEST_ERROR=$($_.Exception.Message)" -ForegroundColor Red; $statusProblems++ }
    Write-Host ("  DEPLOY_DIR={0} DEPLOY_SCRIPT_EXISTS={1} MANIFEST_EXISTS={2}" -f $DeployDir, $depExists, ($null -ne $man))

    if ($depExists) {
        try {
            Assert-StrictAcl -Path $DeployDir -Label 'deployDir' -IsDirectory $true
            Assert-StrictAcl -Path $deployScript -Label 'deployScript' -IsDirectory $false
            if ($null -ne $man) {
                Assert-StrictAcl -Path $manifestFile -Label 'manifest' -IsDirectory $false
            }
            $expectTargets = ($taskUsesTargets -or ($null -ne $man -and [bool]$man.hasTargetsJson))
            if ($expectTargets) {
                if (-not (Test-Path -LiteralPath $deployTargets -PathType Leaf)) {
                    throw "Task/manifest references targets.json but file is missing: $deployTargets"
                }
                Assert-StrictAcl -Path $deployTargets -Label 'deployTargets' -IsDirectory $false
            } elseif (Test-Path -LiteralPath $deployTargets -PathType Leaf) {
                Assert-StrictAcl -Path $deployTargets -Label 'deployTargets' -IsDirectory $false
            }
            Write-Host '  ACL_STRICT_OK=True' -ForegroundColor Green
        } catch {
            Write-Host ("  ACL_STRICT_OK=False ({0})" -f $_.Exception.Message) -ForegroundColor Red
            $statusProblems++
        }
        if (Test-Path -LiteralPath $sourceScript -PathType Leaf) {
            try {
                $h1 = (Get-FileHash -LiteralPath $sourceScript -Algorithm SHA256 -ErrorAction Stop).Hash
                $h2 = (Get-FileHash -LiteralPath $deployScript -Algorithm SHA256 -ErrorAction Stop).Hash
                $inSync = ($h1 -eq $h2)
                Write-Host ("  SCRIPT_IN_SYNC={0}" -f $inSync)
                if (-not $inSync) { $statusProblems++ }
            } catch {
                Write-Host ("  SCRIPT_IN_SYNC=ERROR ({0})" -f $_.Exception.Message) -ForegroundColor Red
                $statusProblems++
            }
        }
    }
    if (Test-Path -LiteralPath $logFile -PathType Leaf) {
        Write-Host '  --- Last 10 log lines ---' -ForegroundColor DarkCyan
        Get-Content -LiteralPath $logFile -Tail 10 -Encoding UTF8 -ErrorAction Stop | ForEach-Object { Write-Host "    $_" }
    } else {
        Write-Host '  LOG: (none yet)' -ForegroundColor DarkGray
    }
    Write-Host ("  STATUS_PROBLEMS={0}" -f $statusProblems)
    if ($statusProblems -gt 0) { exit 2 }
    return
}

if ($Uninstall) {
    $man = $null
    if (Test-Path -LiteralPath $manifestFile -PathType Leaf) {
        $man = Read-ManifestSafe -ManifestPath $manifestFile
    }
    if ($DryRun) {
        Write-Host "=== DRY-RUN UNINSTALL: \$TaskName ===" -ForegroundColor Yellow
        $q = Get-RootTaskStrict -Name $TaskName
        if ($q.Found) {
            $bound = Test-TaskMatchesBinding -Task $q.Task -ExpectedExe $psExe -ExpectedDeployScript $deployScript
            Write-Host ("  TASK_FOUND=True BOUND_OK={0} ACTION={1}" -f $bound, $(if ($bound) { 'UNREGISTER' } else { 'ABORT_FOREIGN_TASK' }))
        } elseif ($q.Error -and $isAdmin) {
            Write-Host ("  TASK_QUERY_ERROR={0}" -f $q.Error) -ForegroundColor Red
        } else {
            $note = if ($isAdmin) { 'NOT_INSTALLED' } else { 'UNREADABLE_OR_NOT_INSTALLED(non-admin)' }
            Write-Host "  TASK_FOUND=False ($note)"
        }
        Write-Host ("  DEPLOY_DIR={0} EXISTS={1} MANIFEST_PRESENT={2} KEEP_LOGS={3} FORCE_CLEAN_DIR={4}" -f $DeployDir, (Test-Path -LiteralPath $DeployDir), ($null -ne $man), [bool]$KeepLogs, [bool]$ForceCleanDir)
        Write-Host '  (Dry-run only: removes ONLY manifest-listed managed files if our bound task was unregistered or -ForceCleanDir is set, and removes DeployDir only if empty afterward.)'
        return
    }

    if (-not $isAdmin) {
        throw 'Administrator privileges are required for -Uninstall. Pass -Uninstall -DryRun to preview.'
    }

    $q = Get-RootTaskStrict -Name $TaskName
    if ($q.Error) {
        throw "Failed to query scheduled task '\$TaskName': $($q.Error)"
    }
    $removedOurTask = $false
    if ($q.Found) {
        if (-not (Test-TaskMatchesBinding -Task $q.Task -ExpectedExe $psExe -ExpectedDeployScript $deployScript)) {
            throw "Refusing to unregister '\$TaskName': existing task does not match expected principal (SYSTEM), author ($taskAuthor), executable, and -File binding ($deployScript)."
        }
        Unregister-ScheduledTask -TaskPath $taskPath -TaskName $TaskName -Confirm:$false -ErrorAction Stop
        $removedOurTask = $true
        Write-Host "Removed scheduled task: \$TaskName" -ForegroundColor Yellow
    } else {
        Write-Host "Scheduled task not found: \$TaskName" -ForegroundColor DarkGray
    }

    if (Test-Path -LiteralPath $DeployDir) {
        if (Test-IsReparsePoint -Path $DeployDir) {
            throw "Refusing to touch reparse point directory: $DeployDir"
        }
        $otherRefs = @(Get-AllOtherTasksUsingDeployDir -ExcludePath $taskPath -ExcludeName $TaskName -TargetDeployDir $DeployDir)
        if ($otherRefs.Count -gt 0) {
            Write-Warning "Keeping $DeployDir because other task(s) still reference it: $($otherRefs -join ', ')"
        } elseif (-not $removedOurTask -and -not $ForceCleanDir) {
            Write-Warning "Task '\$TaskName' was not found; keeping $DeployDir untouched for safety. Re-run with -Uninstall -ForceCleanDir to clean orphaned directory."
        } elseif ($null -eq $man -and -not $ForceCleanDir) {
            Write-Warning "Manifest absent in $DeployDir; refusing to remove unverified directory without -ForceCleanDir."
        } else {
            if ($null -ne $man) {
                if ([string]::IsNullOrWhiteSpace([string]$man.taskName) -or ($man.taskName -ine $TaskName)) {
                    throw "Manifest in $DeployDir has missing or mismatched taskName ('$($man.taskName)', expected '$TaskName'); aborting cleanup."
                }
                if ($null -eq $man.managedFiles -or $man.managedFiles -isnot [System.Array] -or $man.managedFiles.Count -eq 0) {
                    throw "Manifest in $DeployDir has empty or invalid managedFiles list; refusing fallback deletion."
                }
                $managedNames = @($man.managedFiles)
            } else {
                # Only reachable with explicit -ForceCleanDir when manifest is absent: still restrict strictly to known managed filenames
                $managedNames = @('sync-ai-firewall-lock.ps1', 'targets.json', 'sync.log', 'manifest.json')
            }
            if ($KeepLogs -and (Test-Path -LiteralPath $logFile -PathType Leaf)) {
                $bakLog = Join-Path $PSScriptRoot ("..\backups\sync-log-uninstalled-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
                $bakParent = Split-Path -Path $bakLog -Parent
                if (-not (Test-Path -LiteralPath $bakParent)) { New-Item -ItemType Directory -Path $bakParent -Force | Out-Null }
                Copy-Item -LiteralPath $logFile -Destination $bakLog -Force
                Write-Host "Saved log backup: $bakLog" -ForegroundColor Cyan
            }
            foreach ($mf in $managedNames) {
                if ($mf -match '[\\/]' -or $mf -eq '..') { continue }
                $fp = Join-Path $DeployDir $mf
                if (Test-Path -LiteralPath $fp -PathType Leaf) {
                    if (Test-IsReparsePoint -Path $fp) {
                        throw "Refusing to remove reparse point child: $fp"
                    }
                    Recover-ChildFileAcl -FilePath $fp
                    Remove-Item -LiteralPath $fp -Force -ErrorAction Stop
                }
            }
            # Remove directory ONLY if completely empty (never deletes unknown user files)
            $remaining = @(Get-ChildItem -LiteralPath $DeployDir -Force -ErrorAction Stop)
            if ($remaining.Count -eq 0) {
                Remove-Item -LiteralPath $DeployDir -Force -ErrorAction Stop
                Write-Host "Removed empty deployed directory: $DeployDir" -ForegroundColor Yellow
            } else {
                Write-Warning "Removed managed files but kept $DeployDir because $($remaining.Count) unknown item(s) remain."
            }
        }
    } else {
        Write-Host "Deployed directory already absent: $DeployDir" -ForegroundColor DarkGray
    }
    Write-Host 'UNINSTALL_OK=True (source scripts and current firewall rules were left intact.)' -ForegroundColor Green
    return
}

# Install / DryRun-Install validation
$UserHome = Assert-ValidUserHome -Path $UserHome -MustExist $true
$resolvedNpmGlobalDir = Assert-ValidNpmGlobalDir -Path $NpmGlobalDir -TargetUserHome $UserHome

if (-not (Test-Path -LiteralPath $sourceScript -PathType Leaf)) {
    throw "Source script not found: $sourceScript"
}
if (Test-IsReparsePoint -Path $sourceScript) {
    throw "Refusing to deploy from reparse-point source script: $sourceScript"
}

# Read source bytes ONCE and parse exact in-memory text
$srcBytes = [System.IO.File]::ReadAllBytes($sourceScript)
$srcHash  = Get-BytesSha256 -Bytes $srcBytes
$srcText  = [System.Text.Encoding]::UTF8.GetString($srcBytes)
$tokens = $null; $parseErrors = $null
[System.Management.Automation.Language.Parser]::ParseInput($srcText, [ref]$tokens, [ref]$parseErrors) | Out-Null
if ($parseErrors.Count -gt 0) {
    $errSummary = ($parseErrors | ForEach-Object { "L$($_.Extent.StartLineNumber): $($_.Message)" }) -join '; '
    throw "Source script has $($parseErrors.Count) parse error(s): $errSummary"
}

$hasTargetsJson = (-not [string]::IsNullOrWhiteSpace($TargetsJson))
$targetsBytes = $null
$targetsHash  = ''
if ($hasTargetsJson) {
    if (-not (Test-Path -LiteralPath $TargetsJson -PathType Leaf)) {
        throw "TargetsJson file not found: $TargetsJson"
    }
    if (Test-IsReparsePoint -Path $TargetsJson) {
        throw "Refusing to deploy reparse-point TargetsJson: $TargetsJson"
    }
    $targetsBytes = [System.IO.File]::ReadAllBytes($TargetsJson)
    $targetsHash  = Get-BytesSha256 -Bytes $targetsBytes
    Assert-TargetsJsonStrict -Bytes $targetsBytes -TargetUserHome $UserHome
}

$logObj = Get-WinEvent -ListLog $appxLogName -ErrorAction SilentlyContinue
$hasAppxLog = ($null -ne $logObj -and $logObj.IsEnabled)
$xpathCheck = if ($hasAppxLog) { Test-AppxXPathStrict -LogName $appxLogName -XPath $appxXPath } else { $null }
if ($hasAppxLog -and -not $xpathCheck.Valid) {
    throw "AppX event XPath failed validation: $($xpathCheck.Error)"
}
if (-not $hasAppxLog) {
    Write-Warning "AppX event log '$appxLogName' is disabled or unavailable; task will register 2 triggers (Logon + Periodic) without immediate AppX Event400 trigger."
}

$argList = @(
    '-NoProfile',
    '-NonInteractive',
    '-WindowStyle', 'Hidden',
    '-ExecutionPolicy', 'Bypass',
    '-File', (Quote-WinArg $deployScript),
    '-UserHome', (Quote-WinArg $UserHome),
    '-RulePrefix', (Quote-WinArg $RulePrefix),
    '-OnlyIfChanged',
    '-LogFile', (Quote-WinArg $logFile)
)
if ($hasTargetsJson)         { $argList += @('-TargetsJson', (Quote-WinArg $deployTargets)) }
if (-not [string]::IsNullOrWhiteSpace($resolvedNpmGlobalDir)) { $argList += @('-NpmGlobalDir', (Quote-WinArg $resolvedNpmGlobalDir)) }
if ($SkipClaudeDesktop)      { $argList += '-SkipClaudeDesktop' }
if ($SkipClaudeCli)          { $argList += '-SkipClaudeCli' }
if ($SkipClaudeEmbeddedCode) { $argList += '-SkipClaudeEmbeddedCode' }
if ($SkipClaudeNpmSdk)       { $argList += '-SkipClaudeNpmSdk' }
if ($RequireClaudeCli)       { $argList += '-RequireClaudeCli' }
if ($AllowLanForClaudeSsh)   { $argList += '-AllowLanForClaudeSsh' }
if ($DisableCoworkService)   { $argList += '-DisableCoworkService' }
if ($AllowMissing)           { $argList += '-AllowMissing' }
$argStr  = $argList -join ' '
$taskXml = Build-TaskXml -Name $TaskName -Prefix $RulePrefix -ExePath $psExe -Arguments $argStr -Hours $IntervalHours -IncludeEventTrigger $hasAppxLog

if ($DryRun) {
    $parsedXml = [xml]$taskXml
    $trigCount = @($parsedXml.Task.Triggers.ChildNodes).Count
    Write-Host "DRY_RUN_INSTALL_XML_WELLFORMED=True TASK=\$TaskName PREFIX=$RulePrefix TRIGGERS=$trigCount APPX_EVENT_TRIGGER=$hasAppxLog INTERVAL_HOURS=$IntervalHours" -ForegroundColor Cyan
    Write-Host "SOURCE_SCRIPT=$sourceScript SHA256=$srcHash PARSE_ERRORS=0"
    Write-Host "DEPLOY_DIR=$DeployDir (Ancestor-verified under ProgramData; Owner: Administrators; Purged DACL: SYSTEM=F, Administrators=F, Users=RX)"
    Write-Host "DEPLOY_SCRIPT=$deployScript"
    if ($hasTargetsJson) {
        Write-Host "DEPLOY_TARGETS=$deployTargets SHA256=$targetsHash (strictly validated; copied & ACL-hardened inside DeployDir)"
    }
    Write-Host "ACTION=$psExe $argStr"
    if ($hasAppxLog) {
        $sampleStr = if ($xpathCheck.HasSample) { $xpathCheck.SampleTime } else { '0 matching events' }
        Write-Host "XPATH_VALID=True LATEST_EVENT_400=$sampleStr"
    }
    return
}

if (-not $isAdmin) {
    throw 'Administrator privileges are required. Re-run in an elevated PowerShell window, or pass -Status / -DryRun.'
}

# Refuse to overwrite an unrelated task sharing the same name
$existingCheck = Get-RootTaskStrict -Name $TaskName
if ($existingCheck.Error) {
    throw "Failed to inspect existing task '\$TaskName': $($existingCheck.Error)"
}
$prevTaskXml = $null
if ($existingCheck.Found) {
    if (-not (Test-TaskMatchesBinding -Task $existingCheck.Task -ExpectedExe $psExe -ExpectedDeployScript $deployScript)) {
        throw "Refusing to overwrite '\$TaskName': existing task does not match our principal/author/binding ($deployScript)."
    }
    $prevTaskXml = Export-ScheduledTask -TaskPath $taskPath -TaskName $TaskName -ErrorAction Stop
}

# Refuse to take over an existing non-empty foreign directory without our manifest
$dirExisted = Test-Path -LiteralPath $DeployDir
if ($dirExisted) {
    if (Test-IsReparsePoint -Path $DeployDir) {
        throw "Refusing to deploy into reparse point directory: $DeployDir"
    }
    $dirItem = Get-Item -LiteralPath $DeployDir -Force
    if (-not $dirItem.PSIsContainer) {
        throw "Deploy path exists and is not a directory: $DeployDir"
    }
    $existingItems = @(Get-ChildItem -LiteralPath $DeployDir -Force -ErrorAction Stop)
    if ($existingItems.Count -gt 0 -and -not (Test-Path -LiteralPath $manifestFile -PathType Leaf)) {
        throw "Refusing to take over non-empty foreign directory '$DeployDir' (missing manifest.json)."
    }
    if (Test-Path -LiteralPath $manifestFile -PathType Leaf) {
        $oldMan = Read-ManifestSafe -ManifestPath $manifestFile
        if ([string]::IsNullOrWhiteSpace([string]$oldMan.taskName) -or ($oldMan.taskName -ine $TaskName) -or ([string]$oldMan.author -cne $taskAuthor) -or ($null -eq $oldMan.managedFiles) -or ($oldMan.managedFiles -isnot [System.Array]) -or ($oldMan.managedFiles.Count -eq 0)) {
            throw "DeployDir '$DeployDir' has missing, invalid, or foreign manifest (expected author='$taskAuthor', taskName='$TaskName', non-empty managedFiles). Choose a distinct -DeployDir."
        }
    }
}

# Snapshot prior deployed files in memory for automatic rollback on failure
$prevScriptBytes   = if (Test-Path -LiteralPath $deployScript -PathType Leaf)  { [System.IO.File]::ReadAllBytes($deployScript) }  else { $null }
$prevTargetsBytes  = if (Test-Path -LiteralPath $deployTargets -PathType Leaf) { [System.IO.File]::ReadAllBytes($deployTargets) } else { $null }
$prevManifestBytes = if (Test-Path -LiteralPath $manifestFile -PathType Leaf)  { [System.IO.File]::ReadAllBytes($manifestFile) }  else { $null }
$prevLogExisted    = (Test-Path -LiteralPath $logFile -PathType Leaf)

$manifestObj = [ordered]@{
    schemaVersion  = 1
    author         = $taskAuthor
    taskPath       = $taskPath
    taskName       = $TaskName
    rulePrefix     = $RulePrefix
    deployDir      = $DeployDir
    scriptSha256   = $srcHash
    hasTargetsJson = $hasTargetsJson
    targetsSha256  = $targetsHash
    managedFiles   = @('sync-ai-firewall-lock.ps1', 'targets.json', 'sync.log', 'manifest.json')
    updatedAtUtc   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}
$manifestBytes = [System.Text.Encoding]::UTF8.GetBytes(($manifestObj | ConvertTo-Json -Depth 4))
$manifestHash  = Get-BytesSha256 -Bytes $manifestBytes

try {
    if (-not $dirExisted) {
        New-Item -ItemType Directory -Path $DeployDir -Force | Out-Null
    }
    Set-PurgedStrictDirectoryAcl -Path $DeployDir
    Assert-StrictAcl -Path $DeployDir -Label 'deployDir' -IsDirectory $true

    foreach ($f in @($deployScript, $deployTargets, $manifestFile, $logFile)) {
        Recover-ChildFileAcl -FilePath $f
    }

    $depHash = Deploy-HardenedFile -Bytes $srcBytes -ExpectedHash $srcHash -DestPath $deployScript -TempPrefix 'sync-ai-firewall-lock' -Label 'deployScript'
    if ($hasTargetsJson) {
        $depTHash = Deploy-HardenedFile -Bytes $targetsBytes -ExpectedHash $targetsHash -DestPath $deployTargets -TempPrefix 'targets' -Label 'deployTargets'
        Write-Host "Deployed & ACL-verified targets JSON: $deployTargets ($($depTHash.Substring(0,12)))" -ForegroundColor Green
    } elseif (Test-Path -LiteralPath $deployTargets -PathType Leaf) {
        Remove-Item -LiteralPath $deployTargets -Force -ErrorAction Stop
    }
    $null = Deploy-HardenedFile -Bytes $manifestBytes -ExpectedHash $manifestHash -DestPath $manifestFile -TempPrefix 'manifest' -Label 'manifest'
    Write-Host "Deployed, ACL-purged & SHA256-verified: $deployScript ($($depHash.Substring(0,12)))" -ForegroundColor Green

    # Register scheduled task at root '\' via XSD-compliant Task Scheduler 1.2 XML
    $null = [xml]$taskXml
    Register-ScheduledTask -TaskPath $taskPath -TaskName $TaskName -Xml $taskXml -Force -ErrorAction Stop | Out-Null
    Write-Host "Registered scheduled task: \$TaskName (Prefix=$RulePrefix, AppX Event400=$hasAppxLog, AtLogOn+30s, Every ${IntervalHours}h)" -ForegroundColor Green

    # Trigger fresh SYSTEM self-test and confirm a NEW run finishes with LastTaskResult=0
    $preInfo = Get-ScheduledTaskInfo -TaskPath $taskPath -TaskName $TaskName -ErrorAction Stop
    $preRun  = $preInfo.LastRunTime
    if ([math]::Abs(((Get-Date) - $preRun).TotalSeconds) -lt 1.5) {
        Start-Sleep -Milliseconds 1500
    }
    Start-ScheduledTask -TaskPath $taskPath -TaskName $TaskName -ErrorAction Stop

    $deadline = (Get-Date).AddSeconds(125)
    $sawNewRun = $false
    $tState = 'Unknown'
    $postInfo = $preInfo

    do {
        Start-Sleep -Milliseconds 600
        $tState   = [string](Get-ScheduledTask -TaskPath $taskPath -TaskName $TaskName -ErrorAction Stop).State
        $postInfo = Get-ScheduledTaskInfo -TaskPath $taskPath -TaskName $TaskName -ErrorAction Stop
        if ($postInfo.LastRunTime -gt $preRun -or $tState -eq 'Running') {
            $sawNewRun = $true
        }
        if ($sawNewRun -and $tState -ne 'Running' -and $postInfo.LastRunTime -gt $preRun) {
            break
        }
    } while ((Get-Date) -lt $deadline)

    $managedAfter = @(Get-NetFirewallRule -Group $RulePrefix -ErrorAction SilentlyContinue)
    $ok = ($sawNewRun -and $postInfo.LastRunTime -gt $preRun -and $tState -ne 'Running' -and $postInfo.LastTaskResult -eq 0 -and $managedAfter.Count -gt 0)
    Write-Host ("SELF_TEST: NewRun={0} State={1} LastRun={2} LastResult={3} ActiveRules={4} NextRun={5}" -f ($postInfo.LastRunTime -gt $preRun), $tState, $postInfo.LastRunTime, $postInfo.LastTaskResult, $managedAfter.Count, $postInfo.NextRunTime) -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })

    if (Test-Path -LiteralPath $logFile -PathType Leaf) {
        Write-Host '=== Latest sync.log ===' -ForegroundColor Cyan
        Get-Content -LiteralPath $logFile -Tail 5 -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $_" }
    }
    if (-not $ok) {
        throw "Self-test failed for '\$TaskName' (NewRun=$($postInfo.LastRunTime -gt $preRun), State=$tState, LastResult=$($postInfo.LastTaskResult), ActiveRules=$($managedAfter.Count))."
    }
} catch {
    $origErr = $_
    Write-Warning "Deployment/self-test failed ($($origErr.Exception.Message)); rolling back prior state..."
    try {
        if ($null -ne $prevScriptBytes) {
            $null = Deploy-HardenedFile -Bytes $prevScriptBytes -ExpectedHash (Get-BytesSha256 -Bytes $prevScriptBytes) -DestPath $deployScript -TempPrefix 'rollback-script' -Label 'rollbackScript'
        } elseif (Test-Path -LiteralPath $deployScript -PathType Leaf) {
            Remove-Item -LiteralPath $deployScript -Force -ErrorAction SilentlyContinue
        }
        if ($null -ne $prevTargetsBytes) {
            $null = Deploy-HardenedFile -Bytes $prevTargetsBytes -ExpectedHash (Get-BytesSha256 -Bytes $prevTargetsBytes) -DestPath $deployTargets -TempPrefix 'rollback-targets' -Label 'rollbackTargets'
        } elseif (Test-Path -LiteralPath $deployTargets -PathType Leaf) {
            Remove-Item -LiteralPath $deployTargets -Force -ErrorAction SilentlyContinue
        }
        if ($null -ne $prevManifestBytes) {
            $null = Deploy-HardenedFile -Bytes $prevManifestBytes -ExpectedHash (Get-BytesSha256 -Bytes $prevManifestBytes) -DestPath $manifestFile -TempPrefix 'rollback-manifest' -Label 'rollbackManifest'
        } elseif (Test-Path -LiteralPath $manifestFile -PathType Leaf) {
            Remove-Item -LiteralPath $manifestFile -Force -ErrorAction SilentlyContinue
        }
        if ($null -ne $prevTaskXml) {
            Register-ScheduledTask -TaskPath $taskPath -TaskName $TaskName -Xml $prevTaskXml -Force -ErrorAction SilentlyContinue | Out-Null
        } elseif (-not $existingCheck.Found) {
            Unregister-ScheduledTask -TaskPath $taskPath -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        }
        if (-not $prevLogExisted -and (Test-Path -LiteralPath $logFile -PathType Leaf)) {
            Remove-Item -LiteralPath $logFile -Force -ErrorAction SilentlyContinue
        }
        if (-not $dirExisted -and (Test-Path -LiteralPath $DeployDir -PathType Container)) {
            $rem = @(Get-ChildItem -LiteralPath $DeployDir -Force -ErrorAction SilentlyContinue)
            if ($rem.Count -eq 0) {
                Remove-Item -LiteralPath $DeployDir -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {
        Write-Warning "Rollback encountered a secondary error: $($_.Exception.Message)"
    }
    throw $origErr
}
