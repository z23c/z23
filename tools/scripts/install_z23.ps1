# Copyright 2026 Rhett Creighton - Apache License 2.0
#
# install_z23.ps1 - Windows second-stage installer for packaged Z23 runtimes.
#
# Mirrors tools/scripts/install_z23.sh for windows-x86_64:
#   1. Resolves the expected SHA256SUMS digest from three independent pin
#      attestation sources (--attest= / --attest-unreachable=, 2-of-3 agreeing,
#      any disagreement is a loud refusal) or explicit --manifest-sha256=.
#   2. Fetches SHA256SUMS and the closed Windows runtime member set from an
#      HTTP(S) mirror or local release directory under bounded size/time caps.
#   3. Verifies SHA256SUMS against the expected digest and every payload file
#      against SHA256SUMS BEFORE touching the install prefix.
#   4. Installs into immutable release generations under %LOCALAPPDATA%\Z23\generations\,
#      atomically promotes %LOCALAPPDATA%\Z23\current, updates user PATH without
#      requiring Administrator elevation, registers a per-user Windows Scheduled
#      Task background service, verifies local health (rolling back to the
#      previous generation if startup fails), and opens/prints the local browser UI.
#
# Qualification note: platform/packaging/install/install.ps1 stays at its
# refusal sentinel until a physical Windows host proves fresh install, reboot
# persistence, running-image qualification, tamper refusal, and rollback.

[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$RawArgs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Script:PinUnset = '0' * 64
$Script:KnownOrigins = @('baked', 'dns', 'repo')
$Script:RemoteManifestMaxBytes = 4096L
$Script:RemoteBinaryMaxBytes = 134217728L
$Script:RemoteMetadataMaxBytes = 262144L
$Script:RemoteTimeoutSec = 180
$Script:RequiredWindowsBins = @(
    'z23.exe',
    'zclassic23.exe',
    'z23-acme.exe',
    'zclassic23-acme.exe'
)
$Script:AllowedManifestMembers = @(
    'z23.exe',
    'zclassic23.exe',
    'z23-acme.exe',
    'zclassic23-acme.exe',
    'z23-package-verify.exe',
    'zclassic23-package-verify.exe',
    'AGENT_CARD.md',
    'BUILD_INFO',
    'SOURCE_IDENTITY'
)

function Write-Note {
    param([string]$Message)
    [Console]::Error.WriteLine("install_z23: $Message")
}

function Fail-Refuse {
    param([string]$Message)
    throw [System.InvalidOperationException]::new($Message)
}

function Test-ReparsePoint {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path) -or -not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force
    return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Test-Sha256Hex {
    param([string]$Value)
    return ($null -ne $Value) -and ($Value -cmatch '^[0-9a-f]{64}$')
}

function Get-FileSha256Hex {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        $bytes = $sha.ComputeHash($fs)
    } finally {
        $fs.Close()
        $sha.Dispose()
    }
    return ([BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
}

function Test-ValidPinRecord {
    param([string]$Pin)
    if ([string]::IsNullOrEmpty($Pin)) { return $false }
    if ($Pin -ceq "z23-pin-v1:$($Script:PinUnset):$($Script:PinUnset)") { return $false }
    if ($Pin -cnotmatch '^z23-pin-v1:([0-9a-f]{64}):([0-9a-f]{64})$') { return $false }
    if ($Matches[1] -ceq $Script:PinUnset -or $Matches[2] -ceq $Script:PinUnset) { return $false }
    return $true
}

function Parse-PinManifestDigest {
    param([string]$Pin)
    if ($Pin -cmatch '^z23-pin-v1:([0-9a-f]{64}):([0-9a-f]{64})$') {
        return $Matches[1]
    }
    Fail-Refuse "malformed pin record"
}

function Resolve-AttestationQuorum {
    param(
        [hashtable]$Answered,
        [hashtable]$Unreachable
    )
    $firstOrigin = ''
    $firstPin = ''
    foreach ($origin in @($Answered.Keys | Sort-Object)) {
        $pin = $Answered[$origin]
        if ([string]::IsNullOrEmpty($firstPin)) {
            $firstOrigin = $origin
            $firstPin = $pin
            continue
        }
        if ($pin -cne $firstPin) {
            Write-Note "attested pin $firstOrigin=$firstPin"
            Write-Note "attested pin $origin=$pin"
            Fail-Refuse "release pin disagreement between $firstOrigin and $origin - refusing to install either"
        }
    }
    $downParts = @()
    foreach ($origin in @($Unreachable.Keys | Sort-Object)) {
        $downParts += "$origin=$($Unreachable[$origin])"
    }
    $downDesc = if ($downParts.Count -gt 0) { $downParts -join ', ' } else { 'none' }
    if ($Answered.Count -lt 2) {
        Fail-Refuse "release pin quorum: $($Answered.Count) of 3 sources answered, two independent sources are required (unreachable: $downDesc)"
    }
    if ($Answered.Count -lt 3) {
        Write-Note "release pin agreed by $($Answered.Count) of 3 sources (unreachable: $downDesc)"
    }
    return (Parse-PinManifestDigest -Pin $firstPin)
}

function Parse-ManifestContract {
    param([string]$ManifestPath)
    $raw = [System.IO.File]::ReadAllText($ManifestPath, [System.Text.UTF8Encoding]::new($false))
    if ($raw.Length -eq 0) {
        Fail-Refuse "SHA256SUMS is empty"
    }
    if ($raw.Length -gt $Script:RemoteManifestMaxBytes) {
        Fail-Refuse "SHA256SUMS exceeds maximum allowed size ($($Script:RemoteManifestMaxBytes) bytes)"
    }
    $entries = [ordered]@{}
    $lines = $raw -split "`r?`n"
    foreach ($line in $lines) {
        if ($line.Length -eq 0) { continue }
        if ($line -cnotmatch '^([0-9a-f]{64}) [ \*]([A-Za-z0-9._-]+)$') {
            Fail-Refuse "SHA256SUMS contains invalid or unsafe entry: $line"
        }
        $digest = $Matches[1]
        $name = $Matches[2]
        if ($name -eq '.' -or $name -eq '..' -or $name.Contains('..')) {
            Fail-Refuse "SHA256SUMS contains unsafe member name: $name"
        }
        if ($Script:AllowedManifestMembers -notcontains $name) {
            Fail-Refuse "SHA256SUMS contains unexpected member not in closed Windows runtime set: $name"
        }
        if ($entries.Contains($name)) {
            Fail-Refuse "SHA256SUMS lists member twice: $name"
        }
        $entries[$name] = $digest
    }
    foreach ($req in $Script:RequiredWindowsBins) {
        if (-not $entries.Contains($req)) {
            Fail-Refuse "SHA256SUMS is missing required Windows runtime binary: $req"
        }
    }
    return $entries
}

function Get-MemberByteLimit {
    param([string]$Name)
    if ($Name.EndsWith('.exe')) {
        return $Script:RemoteBinaryMaxBytes
    }
    return $Script:RemoteMetadataMaxBytes
}

function Fetch-ReleaseFile {
    param(
        [string]$Source,
        [string]$RelativeName,
        [string]$DestPath,
        [long]$MaxBytes
    )
    if ($Source -match '^https?://') {
        $base = $Source.TrimEnd('/')
        $uri = "$base/$RelativeName"
        Invoke-WebRequest -Uri $uri -OutFile $DestPath -UseBasicParsing `
            -MaximumRedirection 2 -TimeoutSec $Script:RemoteTimeoutSec -ErrorAction Stop | Out-Null
    } else {
        $srcFile = Join-Path $Source $RelativeName
        if (-not (Test-Path -LiteralPath $srcFile -PathType Leaf)) {
            Fail-Refuse "release source missing required file: $srcFile"
        }
        Copy-Item -LiteralPath $srcFile -Destination $DestPath -Force
    }
    $len = (Get-Item -LiteralPath $DestPath).Length
    if ($len -le 0 -or $len -gt $MaxBytes) {
        Fail-Refuse "$RelativeName size ($len bytes) violates allowed bounds (1..$MaxBytes)"
    }
}

function Verify-StagedDirectory {
    param(
        [string]$StageDir,
        [System.Collections.Specialized.OrderedDictionary]$Entries
    )
    foreach ($name in $Entries.Keys) {
        $filePath = Join-Path $StageDir $name
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
            Fail-Refuse "staged runtime missing $name"
        }
        $actual = Get-FileSha256Hex -Path $filePath
        $expected = $Entries[$name]
        if ($actual -cne $expected) {
            Fail-Refuse "SHA-256 mismatch for $name (expected $expected, got $actual) - aborting before install"
        }
    }
}

function Show-GenerationStatus {
    param([string]$GenDir)
    if (-not (Test-Path -LiteralPath $GenDir -PathType Container)) {
        Fail-Refuse "generation directory does not exist: $GenDir"
    }
    $sumsPath = Join-Path $GenDir 'SHA256SUMS'
    $z23Path = Join-Path (Join-Path $GenDir 'bin') 'z23.exe'
    if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
        Fail-Refuse "generation missing SHA256SUMS: $sumsPath"
    }
    if (-not (Test-Path -LiteralPath $z23Path -PathType Leaf)) {
        Fail-Refuse "generation missing bin\z23.exe: $z23Path"
    }
    $entries = Parse-ManifestContract -ManifestPath $sumsPath
    $expected = $entries['z23.exe']
    $actual = Get-FileSha256Hex -Path $z23Path
    $verdict = if ($actual -ceq $expected) { 'consistent' } else { 'mismatch' }
    Write-Output "generation: $(Split-Path -Leaf $GenDir)"
    Write-Output "expected_sha256: $expected"
    Write-Output "actual_sha256: $actual"
    Write-Output "provenance: $verdict"
    if ($verdict -cne 'consistent') {
        exit 1
    }
}

function Set-CurrentGenerationPointer {
    param(
        [string]$Prefix,
        [string]$GenDir,
        [bool]$RecordPrevious = $true
    )
    $currentPtr = Join-Path $Prefix 'current.txt'
    $prevPtr = Join-Path $Prefix 'previous.txt'
    $currentDir = Join-Path $Prefix 'current'

    if ($RecordPrevious -and (Test-Path -LiteralPath $currentPtr -PathType Leaf)) {
        $oldGen = (Get-Content -LiteralPath $currentPtr -Raw).Trim()
        if (-not [string]::IsNullOrEmpty($oldGen) -and $oldGen -ne $GenDir) {
            [System.IO.File]::WriteAllText($prevPtr, "$oldGen`n", [System.Text.UTF8Encoding]::new($false))
        }
    }

    if (Test-Path -LiteralPath $currentDir) {
        if (Test-ReparsePoint $currentDir) {
            (Get-Item -LiteralPath $currentDir -Force).Delete()
        } else {
            Remove-Item -LiteralPath $currentDir -Recurse -Force
        }
    }

    $linked = $false
    try {
        New-Item -ItemType Junction -Path $currentDir -Target $GenDir -ErrorAction Stop | Out-Null
        $linked = $true
    } catch {
        $linked = $false
    }
    if (-not $linked) {
        Copy-Item -LiteralPath $GenDir -Destination $currentDir -Recurse -Force
    }

    [System.IO.File]::WriteAllText($currentPtr, "$GenDir`n", [System.Text.UTF8Encoding]::new($false))
}

function Ensure-UserPathEntry {
    param([string]$BinDir)
    $existing = [Environment]::GetEnvironmentVariable('Path', 'User')
    $parts = @()
    if (-not [string]::IsNullOrEmpty($existing)) {
        $parts = $existing -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
    $already = $false
    foreach ($p in $parts) {
        if ($p.TrimEnd('\').Equals($BinDir.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) {
            $already = $true
            break
        }
    }
    if (-not $already) {
        $updated = if ($parts.Count -gt 0) { ($parts + $BinDir) -join ';' } else { $BinDir }
        [Environment]::SetEnvironmentVariable('Path', $updated, 'User')
        if (-not $env:Path.Contains($BinDir)) {
            $env:Path = "$BinDir;$env:Path"
        }
    }
}

function Register-UserBackgroundTask {
    param(
        [string]$Z23Exe,
        [string]$Datadir
    )
    $taskName = 'Z23Node'
    $argsStr = "-datadir=`"$Datadir`""
    if (Get-Command Register-ScheduledTask -ErrorAction SilentlyContinue) {
        $action = New-ScheduledTaskAction -Execute $Z23Exe -Argument $argsStr
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
            -Settings $settings -Description 'Z23 ZClassic full node and local wallet/explorer service' `
            -Force | Out-Null
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName $taskName
    } else {
        $cmdLine = "`"$Z23Exe`" $argsStr"
        & schtasks.exe /End /TN $taskName 2>$null | Out-Null
        & schtasks.exe /Create /F /SC ONLOGON /TN $taskName /TR $cmdLine | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Fail-Refuse "failed to register Windows user background task $taskName"
        }
        & schtasks.exe /Run /TN $taskName | Out-Null
    }
}

function Wait-LocalNodeHealth {
    param(
        [string]$Z23Exe,
        [string]$Datadir,
        [int]$TimeoutSec = 20
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $null = & $Z23Exe "-datadir=$Datadir" core status brief 2>$null
            if ($LASTEXITCODE -eq 0) {
                return $true
            }
        } catch { }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Write-BrowserUiShortcut {
    param(
        [string]$Prefix,
        [string]$Url
    )
    $urlContent = "[InternetShortcut]`r`nURL=$Url`r`n"
    $shortcutPath = Join-Path $Prefix 'Z23 Local UI.url'
    [System.IO.File]::WriteAllText($shortcutPath, $urlContent, [System.Text.UTF8Encoding]::new($false))
    $startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
    if (Test-Path -LiteralPath $startMenu -PathType Container) {
        $menuLink = Join-Path $startMenu 'Z23 Local UI.url'
        [System.IO.File]::WriteAllText($menuLink, $urlContent, [System.Text.UTF8Encoding]::new($false))
    }
}

function Remove-UserPathEntry {
    param([string]$BinDir)
    if ([string]::IsNullOrWhiteSpace($BinDir)) { return }
    $existing = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ([string]::IsNullOrEmpty($existing)) { return }
    $want = $BinDir.TrimEnd('\', '/')
    $kept = New-Object System.Collections.Generic.List[string]
    $removed = $false
    foreach ($p in ($existing -split ';')) {
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        if ($p.TrimEnd('\', '/').Equals($want, [System.StringComparison]::OrdinalIgnoreCase)) {
            $removed = $true
            continue
        }
        $kept.Add($p)
    }
    if (-not $removed) { return }
    $updated = if ($kept.Count -gt 0) { $kept -join ';' } else { '' }
    [Environment]::SetEnvironmentVariable('Path', $updated, 'User')
    $envKept = New-Object System.Collections.Generic.List[string]
    foreach ($p in ($env:Path -split ';')) {
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        if ($p.TrimEnd('\', '/').Equals($want, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $envKept.Add($p)
    }
    $env:Path = $envKept -join ';'
}

function Assert-UninstallPrefix {
    param([string]$Prefix)
    if ([string]::IsNullOrWhiteSpace($Prefix)) { Fail-Refuse "refusing to uninstall an empty prefix" }
    if ($Prefix -notmatch '^[A-Za-z]:\\') {
        Fail-Refuse "--uninstall requires an absolute installation prefix"
    }
    $Prefix = [System.IO.Path]::GetFullPath($Prefix)
    $seen = @($Prefix.TrimEnd('\', '/'))
    $full = $seen[0]
    if ($seen -notcontains $full) { $seen += $full }
    $root = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrEmpty($full) -or $full -eq $root.TrimEnd('\', '/')) {
        Fail-Refuse "refusing to uninstall $Prefix"
    }
    if (-not [string]::IsNullOrEmpty($env:USERPROFILE)) {
        $home = [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\', '/')
        if ($full.Equals($home, [System.StringComparison]::OrdinalIgnoreCase)) {
            Fail-Refuse "refusing to uninstall $full"
        }
    }
    foreach ($start in $seen) {
        $cursor = $start
        while ($true) {
            if (Test-ReparsePoint $cursor) { Fail-Refuse "refusing to uninstall through reparse point $cursor" }
            $parent = [System.IO.Path]::GetDirectoryName($cursor)
            if ([string]::IsNullOrEmpty($parent) -or $parent -eq $cursor) { break }
            $cursor = $parent
        }
        foreach ($rel in @('bin', 'lib', 'lib\z23', 'share', 'share\z23', 'share\applications', 'generations')) {
            $child = Join-Path $start $rel
            if (Test-ReparsePoint $child) { Fail-Refuse "refusing to uninstall through reparse point $child" }
        }
    }
    return $Prefix
}

function Invoke-Uninstall {
    param(
        [string]$Prefix,
        [string]$Datadir,
        [bool]$SkipService
    )
    $Prefix = Assert-UninstallPrefix $Prefix
    $removed = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrEmpty($env:APPDATA)) {
        $menuDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
        $cursor = $menuDir
        while ($true) {
            if (Test-ReparsePoint $cursor) { Fail-Refuse "refusing to uninstall through reparse point $cursor" }
            $parent = [System.IO.Path]::GetDirectoryName($cursor)
            if ([string]::IsNullOrEmpty($parent) -or $parent -eq $cursor) { break }
            $cursor = $parent
        }
    }
    Remove-UserPathEntry (Join-Path (Join-Path $Prefix 'current') 'bin')
    if ($SkipService) {
        Write-Note "service stop skipped"
    } else {
        $taskName = 'Z23Node'
        $stopped = $false
        if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            if ($null -ne $task) {
                Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
                $stopped = $true
            }
        }
        if (-not $stopped) {
            & schtasks.exe /End /TN $taskName 2>$null | Out-Null
            & schtasks.exe /Query /TN $taskName 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                & schtasks.exe /Delete /F /TN $taskName | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    Fail-Refuse "could not remove scheduled task $taskName"
                }
                $stopped = $true
            }
        }
        if ($stopped) {
            $removed.Add("scheduled-task:$taskName")
        } else {
            Write-Note "no installed user service"
        }
    }
    foreach ($rel in @('generations', 'current', 'current.txt', 'previous.txt', 'Z23 Local UI.url')) {
        $path = Join-Path $Prefix $rel
        if (-not (Test-Path -LiteralPath $path)) { continue }
        if (Test-ReparsePoint $path) {
            if ($rel -eq 'current') {
                (Get-Item -LiteralPath $path -Force).Delete()
            } else {
                Fail-Refuse "refusing to remove reparse point $path"
            }
        } else {
            Remove-Item -LiteralPath $path -Recurse -Force
        }
        $removed.Add($path)
    }
    if (-not [string]::IsNullOrEmpty($env:APPDATA)) {
        $menuLink = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Z23 Local UI.url'
        if (Test-Path -LiteralPath $menuLink) {
            if (Test-ReparsePoint $menuLink) { Fail-Refuse "refusing to remove reparse point $menuLink" }
            Remove-Item -LiteralPath $menuLink -Force
            $removed.Add($menuLink)
        }
    }
    if ($removed.Count -eq 0) {
        Write-Output "removed: none"
    } else {
        foreach ($item in $removed) {
            Write-Output "removed: $item"
        }
    }
    $appData = Join-Path $env:LOCALAPPDATA 'z23-app-data'
    if ([string]::IsNullOrEmpty($env:LOCALAPPDATA)) {
        $appData = Join-Path $HOME '.local\share\z23-app-data'
    }
    Write-Output "user data preserved: $Datadir"
    Write-Output "user data preserved: $appData"
    Write-Note "uninstalled Z23 from $Prefix; user data was preserved"
}

function Invoke-Rollback {
    param(
        [string]$Prefix,
        [string]$Datadir,
        [bool]$SkipService
    )
    $prevPtr = Join-Path $Prefix 'previous.txt'
    if (-not (Test-Path -LiteralPath $prevPtr -PathType Leaf)) {
        Fail-Refuse "no previous generation recorded under $Prefix"
    }
    $prevGen = (Get-Content -LiteralPath $prevPtr -Raw).Trim()
    if ([string]::IsNullOrEmpty($prevGen) -or -not (Test-Path -LiteralPath $prevGen -PathType Container)) {
        Fail-Refuse "recorded previous generation is missing: $prevGen"
    }
    $sumsPath = Join-Path $prevGen 'SHA256SUMS'
    $entries = Parse-ManifestContract -ManifestPath $sumsPath
    Verify-StagedDirectory -StageDir (Join-Path $prevGen 'bin') -Entries $entries
    Set-CurrentGenerationPointer -Prefix $Prefix -GenDir $prevGen -RecordPrevious $false
    Write-Note "rolled back current generation to $prevGen"
    if (-not $SkipService) {
        $z23Exe = Join-Path (Join-Path (Join-Path $Prefix 'current') 'bin') 'z23.exe'
        Register-UserBackgroundTask -Z23Exe $z23Exe -Datadir $Datadir
    }
}

function Run-Selftest {
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("z23-ps1-selftest-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        $mA = 'a' * 64
        $iA = 'b' * 64
        $mB = 'c' * 64
        $pinA = "z23-pin-v1:${mA}:${iA}"
        $pinB = "z23-pin-v1:${mB}:${iA}"

        if (-not (Test-ValidPinRecord -Pin $pinA)) { Fail-Refuse "selftest: valid pin rejected" }
        if (Test-ValidPinRecord -Pin "z23-pin-v1:$($Script:PinUnset):$($Script:PinUnset)") {
            Fail-Refuse "selftest: zero sentinel accepted"
        }

        $d2 = Resolve-AttestationQuorum -Answered @{ baked = $pinA; dns = $pinA } -Unreachable @{ repo = 'fetch-failed' }
        if ($d2 -cne $mA) { Fail-Refuse "selftest: 2-of-3 quorum returned wrong manifest" }

        $d3 = Resolve-AttestationQuorum -Answered @{ baked = $pinA; dns = $pinA; repo = $pinA } -Unreachable @{}
        if ($d3 -cne $mA) { Fail-Refuse "selftest: 3-of-3 quorum returned wrong manifest" }

        $refusedDisagree = $false
        try {
            $null = Resolve-AttestationQuorum -Answered @{ baked = $pinA; dns = $pinB; repo = $pinA } -Unreachable @{}
        } catch { $refusedDisagree = $true }
        if (-not $refusedDisagree) { Fail-Refuse "selftest: disagreement must refuse" }

        $refusedQuorum = $false
        try {
            $null = Resolve-AttestationQuorum -Answered @{ baked = $pinA } -Unreachable @{ dns = 'no-answer'; repo = 'fetch-failed' }
        } catch { $refusedQuorum = $true }
        if (-not $refusedQuorum) { Fail-Refuse "selftest: 1-of-3 quorum must refuse" }

        $relDir = Join-Path $tmp 'release'
        $prefix = Join-Path $tmp 'prefix'
        New-Item -ItemType Directory -Path $relDir -Force | Out-Null
        $sumLines = @()
        foreach ($bin in $Script:RequiredWindowsBins) {
            $p = Join-Path $relDir $bin
            [System.IO.File]::WriteAllText($p, "stub-$bin-v1", [System.Text.UTF8Encoding]::new($false))
            $h = Get-FileSha256Hex -Path $p
            $sumLines += "$h  $bin"
        }
        $sumsFile = Join-Path $relDir 'SHA256SUMS'
        [System.IO.File]::WriteAllText($sumsFile, ($sumLines -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
        $manifestSha = Get-FileSha256Hex -Path $sumsFile

        $entries = Parse-ManifestContract -ManifestPath $sumsFile
        Verify-StagedDirectory -StageDir $relDir -Entries $entries

        $genDir = Join-Path (Join-Path $prefix 'generations') $manifestSha.Substring(0, 16)
        $genBin = Join-Path $genDir 'bin'
        New-Item -ItemType Directory -Path $genBin -Force | Out-Null
        foreach ($bin in $entries.Keys) {
            Copy-Item -LiteralPath (Join-Path $relDir $bin) -Destination (Join-Path $genBin $bin) -Force
        }
        Copy-Item -LiteralPath $sumsFile -Destination (Join-Path $genDir 'SHA256SUMS') -Force
        Set-CurrentGenerationPointer -Prefix $prefix -GenDir $genDir

        $statusOut = Show-GenerationStatus -GenDir $genDir
        if (-not (($statusOut -join "`n").Contains('provenance: consistent'))) {
            Fail-Refuse "selftest: expected consistent provenance"
        }

        [System.IO.File]::WriteAllText((Join-Path $relDir 'z23.exe'), 'tampered', [System.Text.UTF8Encoding]::new($false))
        $refusedTamper = $false
        try {
            Verify-StagedDirectory -StageDir $relDir -Entries $entries
        } catch { $refusedTamper = $true }
        if (-not $refusedTamper) { Fail-Refuse "selftest: tampered payload must refuse" }

        $sentinelRoot = Join-Path $tmp 'userdata'
        $sentinel = Join-Path $sentinelRoot 'KEEP'
        New-Item -ItemType Directory -Path $sentinelRoot -Force | Out-Null
        [System.IO.File]::WriteAllText($sentinel, "keep-datadir`n", [System.Text.UTF8Encoding]::new($false))
        $junk = Join-Path $prefix 'generations'
        New-Item -ItemType Directory -Path (Join-Path $junk 'dead') -Force | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $prefix 'current.txt'), "old`n", [System.Text.UTF8Encoding]::new($false))
        Invoke-Uninstall -Prefix $prefix -Datadir $sentinelRoot -SkipService $true
        if (-not (Test-Path -LiteralPath $sentinel)) {
            Fail-Refuse "selftest: uninstall removed the datadir sentinel"
        }
        if ((Get-Content -LiteralPath $sentinel -Raw) -notmatch 'keep-datadir') {
            Fail-Refuse "selftest: uninstall changed the datadir sentinel"
        }
        if (Test-Path -LiteralPath $junk) {
            Fail-Refuse "selftest: uninstall left generations"
        }

        Write-Output "install_z23.ps1 selftest: PASS"
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Recurse -Force
        }
    }
}

function Show-Usage {
    Write-Output "Usage: install_z23.ps1 --source=<url-or-dir> [--manifest-sha256=<sha256>]"
    Write-Output "       [--attest=<origin>=z23-pin-v1:<m>:<i>] [--attest-unreachable=<origin>=<reason>]"
    Write-Output "       [--prefix=<dir>] [--datadir=<dir>] [--skip-service] [--no-browser]"
    Write-Output "       [--generation-status=<dir>] [--rollback] [--uninstall] [--selftest]"
}

$Source = if ($env:Z23_RELEASE_SOURCE) { $env:Z23_RELEASE_SOURCE } else { '' }
$ManifestSha256 = if ($env:Z23_RELEASE_MANIFEST_SHA256) { $env:Z23_RELEASE_MANIFEST_SHA256 } else { '' }
$Prefix = if ($env:Z23_INSTALL_PREFIX) {
    $env:Z23_INSTALL_PREFIX
} elseif ($env:LOCALAPPDATA) {
    Join-Path $env:LOCALAPPDATA 'Z23'
} else {
    Join-Path $HOME '.local\z23'
}
$Datadir = if ($env:Z23_DATADIR) {
    $env:Z23_DATADIR
} elseif ($env:APPDATA) {
    Join-Path $env:APPDATA 'ZClassic-C23'
} else {
    Join-Path $HOME '.zclassic-c23'
}
$SkipService = ($env:Z23_SKIP_SERVICE -eq '1')
$NoBrowser = ($env:Z23_NO_BROWSER -eq '1')
$DoSelftest = $false
$DoRollback = $false
$DoUninstall = $false
$GenStatusDir = ''
$AnsweredPins = @{}
$UnreachablePins = @{}
$SeenOrigins = @{}
$StageDir = ''

try {
    foreach ($arg in $RawArgs) {
        if ($arg -eq '--help' -or $arg -eq '-h') {
            Show-Usage
            exit 0
        } elseif ($arg -eq '--selftest') {
            $DoSelftest = $true
        } elseif ($arg -eq '--rollback') {
            $DoRollback = $true
        } elseif ($arg -eq '--uninstall') {
            $DoUninstall = $true
        } elseif ($arg -eq '--skip-service') {
            $SkipService = $true
        } elseif ($arg -eq '--no-browser') {
            $NoBrowser = $true
        } elseif ($arg.StartsWith('--source=')) {
            $Source = $arg.Substring(9)
        } elseif ($arg.StartsWith('--manifest-sha256=')) {
            $ManifestSha256 = $arg.Substring(18)
        } elseif ($arg.StartsWith('--prefix=')) {
            $Prefix = $arg.Substring(9)
        } elseif ($arg.StartsWith('--datadir=')) {
            $Datadir = $arg.Substring(10)
        } elseif ($arg.StartsWith('--generation-status=')) {
            $GenStatusDir = $arg.Substring(20)
        } elseif ($arg.StartsWith('--attest=')) {
            $rest = $arg.Substring(9)
            $eq = $rest.IndexOf('=')
            if ($eq -le 0) { Fail-Refuse "malformed --attest argument" }
            $origin = $rest.Substring(0, $eq)
            $pin = $rest.Substring($eq + 1)
            if ($Script:KnownOrigins -notcontains $origin) { Fail-Refuse "unknown attestation origin: $origin" }
            if ($SeenOrigins.ContainsKey($origin)) { Fail-Refuse "attestation origin named twice: $origin" }
            if (-not (Test-ValidPinRecord -Pin $pin)) {
                Fail-Refuse "attestation from $origin is not a valid z23-pin-v1:<sha256>:<sha256> record"
            }
            $SeenOrigins[$origin] = $true
            $AnsweredPins[$origin] = $pin
        } elseif ($arg.StartsWith('--attest-unreachable=')) {
            $rest = $arg.Substring(21)
            $eq = $rest.IndexOf('=')
            if ($eq -le 0) { Fail-Refuse "malformed --attest-unreachable argument" }
            $origin = $rest.Substring(0, $eq)
            $reason = $rest.Substring($eq + 1)
            if ($Script:KnownOrigins -notcontains $origin) { Fail-Refuse "unknown attestation origin: $origin" }
            if ($SeenOrigins.ContainsKey($origin)) { Fail-Refuse "attestation origin named twice: $origin" }
            if ($reason -cnotmatch '^[a-z0-9-]+$') {
                Fail-Refuse "unreachable reason for $origin must be lowercase-dash text"
            }
            $SeenOrigins[$origin] = $true
            $UnreachablePins[$origin] = $reason
        } elseif (-not $arg.StartsWith('-') -and [string]::IsNullOrEmpty($Source)) {
            $Source = $arg
        } else {
            Fail-Refuse "unsupported argument: $arg"
        }
    }

    if ($DoSelftest) {
        Run-Selftest
        exit 0
    }
    if (-not [string]::IsNullOrEmpty($GenStatusDir)) {
        Show-GenerationStatus -GenDir $GenStatusDir
        exit 0
    }
    if ($DoRollback) {
        Invoke-Rollback -Prefix $Prefix -Datadir $Datadir -SkipService $SkipService
        exit 0
    }
    if ($DoUninstall) {
        Invoke-Uninstall -Prefix $Prefix -Datadir $Datadir -SkipService $SkipService
        exit 0
    }

    if ([string]::IsNullOrEmpty($Source)) {
        Fail-Refuse "missing release source; pass --source=<url-or-dir>"
    }

    if ($SeenOrigins.Count -gt 0) {
        $attested = Resolve-AttestationQuorum -Answered $AnsweredPins -Unreachable $UnreachablePins
        if (-not [string]::IsNullOrEmpty($ManifestSha256) -and ($ManifestSha256 -cne $attested)) {
            Fail-Refuse "--manifest-sha256 disagrees with attested release pin ($ManifestSha256 vs $attested)"
        }
        $ManifestSha256 = $attested
    }

    $isRemote = ($Source -match '^https?://')
    if ($isRemote -and -not (Test-Sha256Hex -Value $ManifestSha256)) {
        Fail-Refuse "remote install requires a verified 64-hex --manifest-sha256 or --attest quorum"
    }
    if (-not [string]::IsNullOrEmpty($ManifestSha256) -and -not (Test-Sha256Hex -Value $ManifestSha256)) {
        Fail-Refuse "--manifest-sha256 must be 64 lowercase hex characters"
    }

    $genRoot = Join-Path $Prefix 'generations'
    New-Item -ItemType Directory -Path $genRoot -Force | Out-Null
    $StageDir = Join-Path $genRoot (".incoming." + [guid]::NewGuid().ToString('N'))
    $stageBin = Join-Path $StageDir 'bin'
    New-Item -ItemType Directory -Path $stageBin -Force | Out-Null

    $stagedSums = Join-Path $StageDir 'SHA256SUMS'
    Fetch-ReleaseFile -Source $Source -RelativeName 'SHA256SUMS' -DestPath $stagedSums `
        -MaxBytes $Script:RemoteManifestMaxBytes

    $actualSumsSha = Get-FileSha256Hex -Path $stagedSums
    if (-not [string]::IsNullOrEmpty($ManifestSha256) -and ($actualSumsSha -cne $ManifestSha256)) {
        Fail-Refuse "SHA256SUMS digest mismatch (expected $ManifestSha256, got $actualSumsSha)"
    }

    $entries = Parse-ManifestContract -ManifestPath $stagedSums
    foreach ($name in $entries.Keys) {
        $dest = Join-Path $stageBin $name
        Fetch-ReleaseFile -Source $Source -RelativeName $name -DestPath $dest `
            -MaxBytes (Get-MemberByteLimit -Name $name)
    }
    Verify-StagedDirectory -StageDir $stageBin -Entries $entries

    $genId = $actualSumsSha.Substring(0, 16)
    $genDir = Join-Path $genRoot $genId
    if (-not (Test-Path -LiteralPath $genDir -PathType Container)) {
        Move-Item -LiteralPath $StageDir -Destination $genDir
    } else {
        Verify-StagedDirectory -StageDir (Join-Path $genDir 'bin') -Entries $entries
        Remove-Item -LiteralPath $StageDir -Recurse -Force
    }
    $StageDir = ''

    $prevBefore = ''
    $currentPtr = Join-Path $Prefix 'current.txt'
    if (Test-Path -LiteralPath $currentPtr -PathType Leaf) {
        $prevBefore = (Get-Content -LiteralPath $currentPtr -Raw).Trim()
    }

    Set-CurrentGenerationPointer -Prefix $Prefix -GenDir $genDir
    $currentBin = Join-Path (Join-Path $Prefix 'current') 'bin'
    $z23Exe = Join-Path $currentBin 'z23.exe'

    if (-not $SkipService) {
        Ensure-UserPathEntry -BinDir $currentBin
        New-Item -ItemType Directory -Path $Datadir -Force | Out-Null
        Register-UserBackgroundTask -Z23Exe $z23Exe -Datadir $Datadir
        if (-not (Wait-LocalNodeHealth -Z23Exe $z23Exe -Datadir $Datadir -TimeoutSec 20)) {
            if (-not [string]::IsNullOrEmpty($prevBefore) -and (Test-Path -LiteralPath $prevBefore -PathType Container)) {
                Write-Note "new generation failed local health check; rolling back to $prevBefore"
                Set-CurrentGenerationPointer -Prefix $Prefix -GenDir $prevBefore -RecordPrevious $false
                $prevExe = Join-Path (Join-Path (Join-Path $Prefix 'current') 'bin') 'z23.exe'
                Register-UserBackgroundTask -Z23Exe $prevExe -Datadir $Datadir
            }
            Fail-Refuse "installed z23.exe failed local health check within 20s"
        }
        $uiUrl = 'https://127.0.0.1:8443/explorer'
        Write-BrowserUiShortcut -Prefix $Prefix -Url $uiUrl
        Write-Output "Installed Z23 generation $genId into $Prefix"
        Write-Output "Local UI: $uiUrl"
        Write-Output "Next: z23 status"
        Write-Note "AI MCP: z23 mcp serve (Claude Code / Codex)"
        if (-not $NoBrowser -and [Environment]::UserInteractive) {
            try { Start-Process $uiUrl | Out-Null } catch { }
        }
    } else {
        Write-Output "Installed Z23 generation $genId into $Prefix (service setup skipped)"
        Write-Output "Next: $z23Exe status"
        Write-Note "AI MCP: z23 mcp serve (Claude Code / Codex)"
    }
} catch {
    [Console]::Error.WriteLine("install_z23: REFUSE: $($_.Exception.Message)")
    exit 1
} finally {
    if (-not [string]::IsNullOrEmpty($StageDir) -and (Test-Path -LiteralPath $StageDir)) {
        Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
