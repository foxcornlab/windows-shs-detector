# Inert fixtures and mocked platform services; no Windows files are changed.
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path (Join-Path $root 'System32') -Force | Out-Null
Set-Content (Join-Path $root 'System32/TestHandlers.dll') 'inert fixture'
$harness = @'
param($Root, $Repo)
$env:OS = 'Windows_NT'
$env:SystemRoot = $Root
$env:ProgramData = $Root
function Get-AuthenticodeSignature { param($FilePath) [pscustomobject]@{ Status='Valid'; IsOSBinary=$true; SignerCertificate=$null } }
function Get-WinEvent {
    [CmdletBinding()] param($ListLog, $FilterHashtable, $MaxEvents)
    if ($ListLog) { return [pscustomobject]@{ IsEnabled=$true } }
    foreach ($fixture in @(
        @{ Id=1; Xml='<Data Name="ParentImage">C:\Windows\SystemSettings.exe</Data><Data Name="Image">C:\Temp\unexpected.exe</Data>' },
        @{ Id=1; Xml='<Data Name="ParentImage">C:\Windows\SystemSettings.exe</Data><Data Name="Image">C:\Windows\WerFault.exe</Data>' },
        @{ Id=7; Xml='<Data Name="Image">C:\Windows\SystemSettings.exe</Data><Data Name="ImageLoaded">C:\Windows\System32\TestHandlers.dll</Data><Data Name="Signed">false</Data>' },
        @{ Id=11; Xml='<Data Name="TargetFilename">C:\Windows\System32\TestHandlers.dll</Data>' }
    )) {
        $event = [pscustomobject]@{ Id=$fixture.Id; Xml="<Event><EventData>$($fixture.Xml)</EventData></Event>" }
        $event | Add-Member ScriptMethod ToXml { $this.Xml }
        $event
    }
}
& (Join-Path $Repo 'shs-detect.ps1') -Json -SaveBaseline (Join-Path $Root 'baseline.json') -OutFile (Join-Path $Root 'report.json')
exit $LASTEXITCODE
'@
try {
    $path = Join-Path $root 'harness.ps1'
    Set-Content $path $harness
    & (Get-Process -Id $PID).Path -NoProfile -File $path $root $repo | Out-Null
    if ($LASTEXITCODE -ne 2) { throw "Expected findings exit code 2, got $LASTEXITCODE" }
    $report = Get-Content (Join-Path $root 'report.json') -Raw | ConvertFrom-Json
    $types = @($report.Findings.Type)
    foreach ($expected in @('SYSMON_ID1_SETTINGS_CHILD', 'SYSMON_ID7_UNSIGNED_LOAD', 'SYSMON_ID11_HANDLER_WRITE')) {
        if ($expected -notin $types) { throw "Missing finding: $expected" }
    }
    if (@($report.Findings | Where-Object Type -eq 'SYSMON_ID1_SETTINGS_CHILD').Count -ne 1) { throw 'Allowed child incorrectly flagged' }
    $baseline = Get-Content (Join-Path $root 'baseline.json') -Raw
    if (-not $baseline.TrimStart().StartsWith('[')) { throw 'Single-record baseline must be an array' }
    Write-Output 'PowerShell regression fixtures passed.'
} finally { Remove-Item $root -Recurse -Force }
