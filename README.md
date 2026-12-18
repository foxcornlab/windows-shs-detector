<p align="center">
  <img src="assets/banner.png" alt="windows-shs-detector" width="100%" />
</p>

# `windows-shs-detector`

One-line detector, PE auditor, `YARA` / `Sigma` rules, and `KQL` / `EQL` hunting pack for Settings Handler Substitution (`SHS`) on Windows 11. `SystemSettings.exe` trusts native `GetSetting` handler DLLs in `System32` such as `MusUpdateHandlers.dll` without re-checking handler trust on every UI load. Swapping that DLL leaves no Run keys, scheduled tasks, or startup entries, so `Autoruns` sees nothing even after a reboot.

## `quick run`

Windows (`PowerShell` 5.1+):

```powershell
irm https://raw.githubusercontent.com/foxcornlab/windows-shs-detector/main/shs-detect.ps1 | iex
```

Offline PE scan on macOS, Linux, or Windows (`Python` 3 stdlib only, no dependencies):

```bash
curl -fsSL https://raw.githubusercontent.com/foxcornlab/windows-shs-detector/main/shs_detect.py | python3 - --system32 /path/to/Windows/System32
```

<p align="center">
  <a href="https://foxcornlab.github.io/windows-shs-detector/">
    <img src="assets/video-thumb.png" alt="Play 16:9 explainer video" width="88%" />
  </a>
</p>

[Play explainer video](https://foxcornlab.github.io/windows-shs-detector/) · [Download 16:9 MP4](video/windows-shs-explainer-landscape.mp4) · see [`video/PROVENANCE.json`](video/PROVENANCE.json).

## `what it checks`

- Authenticode signature status and `IsOSBinary` on `System32\*Handlers*.dll` in `shs-detect.ps1`, plus Data Directory `[4]` certificate presence in `shs_detect.py`
- PE32 and PE32+ Export Directory entries for `GetSetting`, export forwarders pointing to `*_real.*`, and proxy staging indicators (`UpdateStatus3`, `URLDownloadToFile`, `WinHttpOpen`, `ShellExecute`)
- co-located `*Handlers*_real.dll` backup files in `System32` and `C:\ProgramData\FakeKB`
- `Microsoft-Windows-Sysmon/Operational` logs from the last 7 days when present: Event ID `7` unsigned handler loads in `SystemSettings.exe`, Event ID `1` unexpected child processes from `SystemSettings.exe`, and Event ID `11` writes to `*Handlers*.dll`
- SHA-256 baseline capture and drift comparison, returning exit code `2` when anything suspicious is found

## `other options`

```powershell
# save a clean baseline from a known-good host
.\shs-detect.ps1 -SaveBaseline .\shs-baseline.json

# compare against a baseline and write JSON
.\shs-detect.ps1 -CompareBaseline .\shs-baseline.json -Json -OutFile .\shs-report.json

# check every DLL in System32
.\shs-detect.ps1 -AllSystem32
```

```bash
# offline scan with JSON output
python3 shs_detect.py --system32 /mnt/win11/Windows/System32 --json

# YARA scan on a mounted System32 folder
yara -r rules/yara/shs_handler_proxy.yar /mnt/win11/Windows/System32/
```

## `included rules`

| path | what it covers |
| --- | --- |
| [`shs-detect.ps1`](shs-detect.ps1) | live Windows Authenticode, `*_real.dll`, `Sysmon` `7`/`1`/`11`, and baseline drift script |
| [`shs_detect.py`](shs_detect.py) | cross-platform PE32/PE32+ Export Directory and Security Table scanner |
| [`rules/yara/shs_handler_proxy.yar`](rules/yara/shs_handler_proxy.yar) | `YARA` rules for `MusUpdateHandlers` and generic `*Handlers*_real.dll` proxies |
| [`rules/sigma/`](rules/sigma) | `Sysmon` Event ID `11`, `7`, and `1` Sigma rules |
| [`queries/hunting-queries.md`](queries/hunting-queries.md) | Defender XDR / Sentinel `KQL` and Elastic `EQL` queries |

## `credits`

Original technique by **0x12 Dark Development (S12)**: [write-up](https://blog.0x12darkdev.net/posts/fake-windows-update-injector) · [FakeWindowsUpdateInjector](https://github.com/S12cybersecurity/FakeWindowsUpdateInjector).

Architecture report and `Modified DLL Finder` suite in [`foxcornlab/modified-dll-finder`](https://github.com/foxcornlab/modified-dll-finder), maintained by Vineeth Kumar ([XEEA](https://xeea.net) · [foxcornlab](https://github.com/foxcornlab)).
