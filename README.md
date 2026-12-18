<p align="center">
  <img src="assets/banner.png" alt="Windows SHS Detector — XEEA Detection Pack" width="100%" />
</p>

# `windows-shs-detector`

Zero-dependency detector, baseline-drift auditor, `YARA` / `Sigma` rules, and `KQL` / `EQL` hunting pack for **Settings Handler Substitution (SHS)** in Windows 11. `SystemSettings.exe` pulls update status and button actions from native `GetSetting` handler DLLs in `System32` (`MusUpdateHandlers.dll`) without run keys, scheduled tasks, or startup entries — leaving Autoruns empty even when persistence survives every reboot. This pack catches unsigned or proxy-substituted `*Handlers*.dll` binaries, co-located `*_real.dll` export forwarders, and unsigned `ImageLoad` / unexpected child-process lineage in `SystemSettings.exe`.

## `One-line audit`

**Windows (PowerShell 5.1+):**

```powershell
irm https://raw.githubusercontent.com/foxcornlab/windows-shs-detector/main/shs-detect.ps1 | iex
```

**Cross-platform offline PE scan (macOS / Linux / Windows Python 3):**

```bash
curl -fsSL https://raw.githubusercontent.com/foxcornlab/windows-shs-detector/main/shs_detect.py | python3 - --system32 /path/to/Windows/System32
```

<p align="center">
  <a href="video/windows-shs-explainer-landscape.mp4">
    <img src="assets/video-thumb.png" alt="Watch 16:9 Animated Explainer" width="88%" />
  </a>
</p>

Animated explainer ([`video/windows-shs-explainer-landscape.mp4`](video/windows-shs-explainer-landscape.mp4)) — see [`video/PROVENANCE.json`](video/PROVENANCE.json).

## `What it checks`

- **Authenticode & OS binary trust (`System32\*Handlers*.dll`):** Flags non-`Valid` or non-OS (`IsOSBinary = false`) signatures in `shs-detect.ps1`, and verifies Data Directory `[4]` Security certificate tables in `shs_detect.py`.
- **`GetSetting` export & proxy forwarding:** Parses PE32/PE32+ Export Directories for `GetSetting`, RVA-range export forwarders pointing to `*_real.*`, and proxy staging indicators (`UpdateStatus3`, `URLDownloadToFile`, `WinHttpOpen`, `ShellExecute`).
- **Co-located backup artifacts:** Hunts `*Handlers*_real.dll` inside `System32` and `C:\ProgramData\FakeKB`.
- **Sysmon telemetry (`last 7 days`):** Queries `Microsoft-Windows-Sysmon/Operational` (when enabled) for Event ID `7` unsigned `*Handlers*.dll` loads in `SystemSettings.exe`, Event ID `1` unexpected child processes of `SystemSettings.exe`, and Event ID `11` handler DLL writes in `System32`.
- **SHA-256 baseline drift:** Captures clean host baselines (`-SaveBaseline` / `--save-baseline`) and flags `NEW_FILE` or `HASH_CHANGED` on subsequent sweeps (`-CompareBaseline` / `--compare-baseline`), returning exit code `2` on findings for CI/EDR automation.

## `Usage`

```powershell
# Save clean baseline on a known-good Windows 11 host
.\shs-detect.ps1 -SaveBaseline .\shs-baseline.json

# Run full check against baseline and export JSON report
.\shs-detect.ps1 -CompareBaseline .\shs-baseline.json -Json -OutFile .\shs-report.json

# Scan every *.dll in System32 instead of only *Handlers*.dll
.\shs-detect.ps1 -AllSystem32
```

```bash
# Offline Python PE inspection + JSON output
python3 shs_detect.py --system32 /mnt/win11/Windows/System32 --json

# Scan mounted System32 tree with YARA
yara -r rules/yara/shs_handler_proxy.yar /mnt/win11/Windows/System32/
```

## `Rules & hunting queries`

| Path | Purpose |
| --- | --- |
| [`shs-detect.ps1`](shs-detect.ps1) | Live Windows Authenticode, `*_real.dll`, Sysmon ID `7`/`1`/`11`, and baseline drift one-liner |
| [`shs_detect.py`](shs_detect.py) | Cross-platform PE32/PE32+ Export Directory & Security Table analyzer (stdlib only) |
| [`rules/yara/shs_handler_proxy.yar`](rules/yara/shs_handler_proxy.yar) | YARA signatures for `MusUpdateHandlers` proxies and generic `*Handlers*_real.dll` forwarders |
| [`rules/sigma/`](rules/sigma) | Sysmon Event ID `11` (`FileCreate`), `7` (`ImageLoad`), and `1` (`ProcessCreate`) Sigma detections |
| [`queries/hunting-queries.md`](queries/hunting-queries.md) | Ready-to-run Microsoft Defender XDR / Sentinel `KQL` and Elastic `EQL` queries |

## `Related research & credits`

- **Full architecture write-up & lab PoC:** [`foxcornlab/windows-shs-research`](https://github.com/foxcornlab/windows-shs-research)
- **Original technique:** [0x12 Dark Development (S12)](https://blog.0x12darkdev.net/posts/fake-windows-update-injector) — [`FakeWindowsUpdateInjector`](https://github.com/S12cybersecurity/FakeWindowsUpdateInjector)
- **Author & detections:** Vineeth Kumar ([XEEA](https://xeea.net) · [foxcornlab](https://github.com/foxcornlab))
