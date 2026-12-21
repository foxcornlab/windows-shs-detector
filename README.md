<p align="center">
  <img src="assets/banner.png" alt="Windows SHS Detector" width="100%" />
</p>

# Windows SHS Detector

A small defensive toolkit for checking Windows Settings handler DLLs: a live PowerShell audit, an offline Python scanner, and YARA, Sigma, KQL, and EQL hunting rules.

It follows [0x12 Dark Development’s Fake Windows Update Injector research](https://blog.0x12darkdev.net/posts/fake-windows-update-injector), which demonstrates a fake update entry inside the Windows Settings app using a replaced handler DLL. That setup requires existing privileges to replace a protected system file. This repository focuses on the files and telemetry defenders can inspect afterward.

**Start here:** [Run an audit](#run-an-audit) · [Read the results](#read-the-results) · [Hunting rules](#hunting-rules) · [Credits](#credits)

<p align="center">
  <a href="video/windows-shs-explainer-landscape.mp4">
    <img src="assets/video-thumb.png" alt="Windows Settings handler substitution explainer" width="88%" />
  </a>
</p>

[Watch the landscape explainer](https://foxcornlab.github.io/windows-shs-detector/) · [Download MP4](video/windows-shs-explainer-landscape.mp4) · [Video provenance](video/PROVENANCE.json)

The video is an animated explanation, including a recreated Settings interface. It is not footage of a Windows validation run. The detection heuristics are experimental.

## Run an audit

Clone or download this repository and review the script before running it. The scanners read DLLs without loading them; baseline and report files are written only when requested. They do not repair or replace system files.

### Live Windows audit

Use **64-bit Windows PowerShell 5.1+ or PowerShell 7**. A 32-bit shell can redirect System32 access to SysWOW64. An elevated shell may be needed to read event logs and protected files.

```powershell
.\shs-detect.ps1

# Write a JSON report
.\shs-detect.ps1 -Json -OutFile .\shs-report.json

# Skip optional Sysmon history
.\shs-detect.ps1 -SkipEventLogs
```

PowerShell checks Authenticode status and `IsOSBinary`, ASCII indicators such as `GetSetting` and `_real.`, handler backup files, and the `ProgramData\FakeKB` staging marker. Its string checks are heuristics; they do not parse the PE export table.

When available, it also checks Sysmon events **1, 7, and 11** from the last seven days, using named XML fields. The query is capped at the latest **1,000 matching events**; `SysmonLimitReached` indicates that older events may have been omitted. A readable Sysmon log does not establish that all three event types were enabled or retained.

### Offline scan

Use **Python 3.10+**, with no third-party packages. Point it at a mounted Windows image or an extracted handler folder.

```bash
python3 shs_detect.py --system32 /mnt/windows/Windows/System32
python3 shs_detect.py --system32 /mnt/windows/Windows/System32 --json --out-file shs-report.json
```

Python parses PE32/PE32+ export names and forwarders, records embedded certificate-table presence, searches for proxy markers, and hashes the files. **It does not verify Authenticode signatures or Windows catalog signing.** A missing embedded certificate table does not prove a DLL is unsigned; a present table does not prove trust.

Both scanners select `*Handlers*.dll` by default. Use PowerShell’s `-AllSystem32` or Python’s `--all-dlls` to broaden the scan. Broader scans will include unrelated DLLs and need more triage.

## Compare with a baseline

Capture a baseline from a separately verified, known-good system. Compare the same directory scope and Windows build; legitimate servicing updates can change hashes. Baselines record observations, not a guarantee that the source was clean.

```powershell
.\shs-detect.ps1 -SaveBaseline .\known-good.json
.\shs-detect.ps1 -CompareBaseline .\known-good.json -Json
```

```bash
python3 shs_detect.py --system32 /mnt/windows/Windows/System32 --save-baseline known-good.json
python3 shs_detect.py --system32 /mnt/windows/Windows/System32 --compare-baseline known-good.json --json
```

Comparisons report new, modified, and missing DLLs. Keep separate baseline files for each scanner; their JSON schemas differ. Input and output baseline paths must be different.

## Read the results

| Result | Meaning |
| --- | --- |
| `CLEAN` | No configured heuristic matched the files and telemetry inspected. This is not a system-wide assurance. |
| `SUSPICIOUS` | Reviewable indicators were found. For example, Python reports missing embedded certificates without claiming signature verification. |
| `DETECTED` | At least one high or critical heuristic matched. Confirm its cause before treating it as a compromise. |

Both scripts return **0** for `CLEAN` and **2** for findings. Python returns **1** for scan, baseline, or output errors; PowerShell terminates on required scan or file errors. An empty selection is an error. With the downloaded PowerShell script, check `$LASTEXITCODE`; findings intentionally produce a nonzero exit status.

Start triage with file provenance, Windows servicing history, signature checks on a Windows host, and a trusted baseline. `_real.dll` siblings and `FakeKB` are indicators of the documented example, not universal requirements. Normal network APIs, vendor DLLs, Windows updates, and Settings-launched applications can produce matches. Absence of these indicators cannot rule out other replacements.

**Compatibility note:** Python’s former `UNSIGNED_PE` finding is now `MISSING_EMBEDDED_CERTIFICATE` to describe what the offline check actually observes. Update consumers that match finding types.

## Hunting rules

| File | Use |
| --- | --- |
| [shs-detect.ps1](shs-detect.ps1) | Live Windows signatures, string indicators, backups, Sysmon, and baseline drift |
| [shs_detect.py](shs_detect.py) | Offline PE inspection, embedded certificate presence, and baseline drift |
| [YARA rules](rules/yara/shs_handler_proxy.yar) | Static markers associated with the published proxy example |
| [Sigma rules](rules/sigma/) | Handler file creation, unsigned System32 DLL loads, and Settings child processes |
| [Hunting queries](queries/hunting-queries.md) | Defender XDR / Sentinel KQL and Elastic EQL starting points |

```bash
yara -r rules/yara/shs_handler_proxy.yar /mnt/windows/Windows/System32/
```

Enable the relevant telemetry before relying on a rule. Sysmon Event 7 is not enabled by default. Sigma rules need conversion for your backend; KQL and EQL need the documented tables and fields. Validate and tune them against normal endpoint behavior before deploying alerts.

## Development and validation

```bash
python3 -m unittest discover -s tests -v
```

The suite uses inert PE fixtures and mocked Windows services. If `pwsh` is installed, it also exercises the PowerShell script with synthetic Sysmon XML. CI runs on Ubuntu and Windows, checks PowerShell 5.1 syntax on Windows, compiles YARA, and parses Sigma YAML. These checks do not replace live Windows endpoint testing or query execution in your SIEM.

## Credits

Original technique and published research: **0x12 Dark Development (S12)** — [write-up](https://blog.0x12darkdev.net/posts/fake-windows-update-injector) · [FakeWindowsUpdateInjector](https://github.com/S12cybersecurity/FakeWindowsUpdateInjector). The YARA rules here build on indicators documented in that research.

Defensive tooling and explainer: **Vineeth Kumar** — [foxcornlab](https://github.com/foxcornlab) · [XEEA](https://xeea.net). Related Windows provenance analysis and tooling: [writable-authority](https://github.com/foxcornlab/writable-authority).

[MIT license](LICENSE).
