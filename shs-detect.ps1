#requires -Version 5.1
<#
.SYNOPSIS
  Windows Settings Handler Substitution (SHS) One-Line Detector & Integrity Auditor.
.DESCRIPTION
  Zero-dependency PowerShell detector built at XEEA for Settings Handler Substitution:
    1. Audits System32\*Handlers*.dll Authenticode signatures & IsOSBinary status.
    2. Checks ASCII markers for GetSetting, *_real.* references, and network/exec APIs.
    3. Hunts orphaned *_real.dll backups and payload staging directories (e.g. C:\ProgramData\FakeKB).
    4. Queries Sysmon Event IDs 7, 1, and 11 (when Sysmon log is present) over the last 7 days.
    5. Supports SHA-256 baseline capture & drift checks (-SaveBaseline / -CompareBaseline).
.EXAMPLE
  irm https://raw.githubusercontent.com/foxcornlab/windows-shs-detector/main/shs-detect.ps1 | iex
  .\shs-detect.ps1 -SaveBaseline .\shs-baseline.json
  .\shs-detect.ps1 -CompareBaseline .\shs-baseline.json -Json
#>
[CmdletBinding()]
param(
    [switch]$AllSystem32,
    [switch]$SkipEventLogs,
    [switch]$Json,
    [string]$SaveBaseline,
    [string]$CompareBaseline,
    [string]$OutFile
)

$ErrorActionPreference = "Stop"
if ($env:OS -ne "Windows_NT") { throw "Run this scanner on Windows; use shs_detect.py for offline images." }
if ($SaveBaseline -and $CompareBaseline -and
    [IO.Path]::GetFullPath($SaveBaseline) -eq [IO.Path]::GetFullPath($CompareBaseline)) {
    throw "Baseline input and output must be different files."
}

function Test-AsciiMarker {
    param([string]$BytesText, [string]$Needle)
    return $BytesText.IndexOf($Needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
}

$sys32 = Join-Path $env:SystemRoot "System32"
$pattern = if ($AllSystem32) { "*.dll" } else { "*Handlers*.dll" }
$files = @(Get-ChildItem -Path $sys32 -Filter $pattern -File)
if ($files.Count -eq 0) { throw "No matching DLLs found in $sys32." }

$records = @()
$findings = @()

foreach ($f in $files) {
    $sig = Get-AuthenticodeSignature -FilePath $f.FullName
    $hash = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash

    $hasGetSetting = $false
    $hasRealForward = $false
    $hasNetOrExec = $false
    $matchedIndicators = @()

    try {
        $rawBytes = [IO.File]::ReadAllBytes($f.FullName)
        $ascii = [Text.Encoding]::ASCII.GetString($rawBytes)
        $hasGetSetting = Test-AsciiMarker $ascii "GetSetting"
        $hasRealForward = Test-AsciiMarker $ascii "_real."
        foreach ($api in @("URLDownloadToFile", "WinHttpOpen", "ShellExecute", "UpdateStatus3")) {
            if (Test-AsciiMarker $ascii $api) { $matchedIndicators += $api }
        }
        if ($matchedIndicators.Count -gt 0) { $hasNetOrExec = $true }
    } catch { throw "Cannot read $($f.FullName): $_" }

    $status = if ($sig) { [string]$sig.Status } else { "Unknown" }
    $isOs = if ($sig) { [bool]$sig.IsOSBinary } else { $false }
    $signer = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "" }

    $rec = [pscustomobject]@{
        Name              = $f.Name
        Path              = $f.FullName
        SHA256            = $hash
        Size              = $f.Length
        SignatureStatus   = $status
        IsOSBinary        = $isOs
        Signer            = $signer
        HasGetSetting     = $hasGetSetting
        HasRealForwarder  = $hasRealForward
        Indicators        = $matchedIndicators
        LastWriteUtc      = $f.LastWriteTimeUtc.ToString("o")
    }
    $records += $rec

    if ($status -ne "Valid" -or -not $isOs) {
        $sev = if ($hasRealForward -or $hasNetOrExec) { "CRITICAL" } else { "HIGH" }
        $findings += [pscustomobject]@{
            Severity = $sev
            Type     = "UNTRUSTED_HANDLER_DLL"
            Target   = $f.FullName
            Detail   = "Status=$status IsOSBinary=$isOs GetSetting=$hasGetSetting Forwarder=$hasRealForward Indicators=$($matchedIndicators -join ',')"
            SHA256   = $hash
        }
    } elseif ($hasRealForward) {
        $findings += [pscustomobject]@{
            Severity = "MEDIUM"
            Type     = "PROXY_FORWARDER_STRING"
            Target   = $f.FullName
            Detail   = "Signed DLL references *_real.* string"
            SHA256   = $hash
        }
    }
}

# Check for *_real.dll backup artifacts and known lab staging marker
$backups = Get-ChildItem -Path $sys32 -Filter "*Handlers*_real.dll" -File
foreach ($b in $backups) {
    $bHash = (Get-FileHash -Path $b.FullName -Algorithm SHA256).Hash
    $findings += [pscustomobject]@{
        Severity = "CRITICAL"
        Type     = "BACKUP_DLL_ARTIFACT"
        Target   = $b.FullName
        Detail   = "Co-located *_real.dll handler backup present in System32"
        SHA256   = $bHash
    }
}

$markerDir = Join-Path $env:ProgramData "FakeKB"
if (Test-Path $markerDir) {
    $findings += [pscustomobject]@{
        Severity = "HIGH"
        Type     = "STAGING_MARKER_DIR"
        Target   = $markerDir
        Detail   = "Staging artifact directory detected"
        SHA256   = ""
    }
}

# Baseline save & drift compare
$drifts = @()

if ($CompareBaseline) {
    if (-not (Test-Path $CompareBaseline)) {
        throw "Baseline file not found: $CompareBaseline"
    }
    $base = Get-Content -Path $CompareBaseline -Raw | ConvertFrom-Json
    $baseMap = @{}
    if (-not $base) { throw "Baseline is empty." }
    foreach ($entry in $base) {
        if (-not $entry.Name -or $entry.SHA256 -notmatch '^[0-9a-fA-F]{64}$' -or $baseMap.ContainsKey($entry.Name)) {
            throw "Invalid baseline entry or duplicate DLL name."
        }
        $baseMap[$entry.Name] = $entry.SHA256
    }
    foreach ($name in $baseMap.Keys) {
        if ($name -notin $records.Name) {
            $findings += [pscustomobject]@{
                Severity = "HIGH"; Type = "BASELINE_DRIFT_MISSING"; Target = (Join-Path $sys32 $name)
                Detail = "Baseline DLL missing from scan"; SHA256 = $baseMap[$name]
            }
        }
    }

    foreach ($r in $records) {
        if (-not $baseMap.ContainsKey($r.Name)) {
            $d = [pscustomobject]@{ Name = $r.Name; Drift = "NEW_FILE"; SHA256 = $r.SHA256 }
            $drifts += $d
            $findings += [pscustomobject]@{
                Severity = "HIGH"
                Type     = "BASELINE_DRIFT_NEW"
                Target   = $r.Path
                Detail   = "New handler DLL not in baseline"
                SHA256   = $r.SHA256
            }
        } elseif ($baseMap[$r.Name] -ne $r.SHA256) {
            $d = [pscustomobject]@{ Name = $r.Name; Drift = "HASH_CHANGED"; SHA256 = $r.SHA256 }
            $drifts += $d
            $findings += [pscustomobject]@{
                Severity = "CRITICAL"
                Type     = "BASELINE_DRIFT_MODIFIED"
                Target   = $r.Path
                Detail   = "SHA256 differs from baseline ($($baseMap[$r.Name]) -> $($r.SHA256))"
                SHA256   = $r.SHA256
            }
        }
    }
}

if ($SaveBaseline) {
    ConvertTo-Json -InputObject @($records) -Depth 4 | Set-Content -Path $SaveBaseline -Encoding UTF8
    if (-not $Json) {
        Write-Host "[XEEA SHS-Detector] Saved baseline ($($records.Count) DLLs) -> $SaveBaseline" -ForegroundColor Cyan
    }
}


# Sysmon Event IDs 7, 1, 11 telemetry check (best-effort)
$sysmonAvailable = $false
if (-not $SkipEventLogs) {
    $sysmonLog = Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction SilentlyContinue
    if ($sysmonLog -and $sysmonLog.IsEnabled) {
        $sysmonAvailable = $true
        $since = (Get-Date).AddDays(-7)
        $events = Get-WinEvent -FilterHashtable @{
            LogName   = "Microsoft-Windows-Sysmon/Operational"
            Id        = 1, 7, 11
            StartTime = $since
        } -MaxEvents 1000 -ErrorAction SilentlyContinue -ErrorVariable eventErrors
        if ($eventErrors | Where-Object { $_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*" }) {
            throw "Sysmon query failed: $eventErrors"
        }

        foreach ($ev in $events) {
            # Named XML fields avoid localized message text and ParentImage/Image collisions.
            $fields = @{}
            foreach ($node in ([xml]$ev.ToXml()).Event.EventData.Data) {
                $fields[$node.Name] = [string]$node.'#text'
            }
            $msg = "Image=$($fields.Image) ParentImage=$($fields.ParentImage) ImageLoaded=$($fields.ImageLoaded) TargetFilename=$($fields.TargetFilename)"
            if ($ev.Id -eq 7 -and $fields.Image -match "\\SystemSettings\.exe$" -and $fields.ImageLoaded -match "Handlers.*\.dll$" -and $fields.Signed -eq "false") {
                $findings += [pscustomobject]@{
                    Severity = "CRITICAL"
                    Type     = "SYSMON_ID7_UNSIGNED_LOAD"
                    Target   = "SystemSettings.exe"
                    Detail   = ($msg -split "`r?`n" | Select-Object -First 6) -join " | "
                    SHA256   = ""
                }
            } elseif ($ev.Id -eq 1 -and $fields.ParentImage -match "\\SystemSettings\.exe$" -and $fields.Image -notmatch "\\(SystemSettings|WerFault|conhost|smartscreen)\.exe$") {
                $findings += [pscustomobject]@{
                    Severity = "HIGH"
                    Type     = "SYSMON_ID1_SETTINGS_CHILD"
                    Target   = "SystemSettings.exe"
                    Detail   = ($msg -split "`r?`n" | Select-Object -First 6) -join " | "
                    SHA256   = ""
                }
            } elseif ($ev.Id -eq 11 -and $fields.TargetFilename -match "\\System32\\.*Handlers.*\.dll$") {
                $findings += [pscustomobject]@{
                    Severity = "MEDIUM"
                    Type     = "SYSMON_ID11_HANDLER_WRITE"
                    Target   = "System32"
                    Detail   = ($msg -split "`r?`n" | Select-Object -First 5) -join " | "
                    SHA256   = ""
                }
            }
        }
    }
}

$verdict = "CLEAN"
if ($findings | Where-Object { $_.Severity -in @("CRITICAL", "HIGH") }) {
    $verdict = "DETECTED"
} elseif ($findings.Count -gt 0) {
    $verdict = "SUSPICIOUS"
}

$report = [pscustomobject]@{
    Tool             = "windows-shs-detector (XEEA)"
    Host             = $env:COMPUTERNAME
    TimestampUtc     = (Get-Date).ToUniversalTime().ToString("o")
    ScannedDirectory = $sys32
    FilesAudited     = $records.Count
    GetSettingDLLs   = ($records | Where-Object HasGetSetting).Count
    SysmonChecked    = $sysmonAvailable
    SysmonEventLimit = 1000
    SysmonLimitReached = (@($events).Count -ge 1000)
    Verdict          = $verdict
    FindingsCount    = $findings.Count
    Findings         = $findings
    Handlers         = $records
}

if ($OutFile) {
    $report | ConvertTo-Json -Depth 6 | Set-Content -Path $OutFile -Encoding UTF8
}

if ($Json) {
    $report | ConvertTo-Json -Depth 6
} else {
    $color = switch ($verdict) { "DETECTED" { "Red" } "SUSPICIOUS" { "Yellow" } default { "Green" } }
    Write-Host ""
    Write-Host "=== Windows SHS Detector (XEEA) ===" -ForegroundColor White
    Write-Host "Host       : $($report.Host)"
    Write-Host "Directory  : $sys32 ($($records.Count) DLLs audited, $($report.GetSettingDLLs) GetSetting handlers)"
    Write-Host "Sysmon     : $(if ($sysmonAvailable) { 'Checked (last 7d)' } else { 'Not present / skipped' })"
    Write-Host "Verdict    : $verdict ($($findings.Count) finding(s))" -ForegroundColor $color
    Write-Host ""
    if ($findings.Count -gt 0) {
        $findings | Select-Object Severity, Type, Target, Detail | Format-Table -Wrap -AutoSize
    } else {
        Write-Host "All audited handler DLLs carry valid Microsoft OS signatures with no *_real.dll proxy artifacts." -ForegroundColor Green
    }
}

$exitCode = if ($verdict -eq "CLEAN") { 0 } else { 2 }
if ($PSCommandPath) { exit $exitCode }
