# Threat-Hunting Queries: Settings Handler Substitution (SHS)

**Author:** Vineeth Kumar (Foxcorn Lab)  
**Antecedent technique:** 0x12 Dark Development (S12) — [blog](https://blog.0x12darkdev.net/posts/fake-windows-update-injector) · [PoC](https://github.com/S12cybersecurity/FakeWindowsUpdateInjector)

---

## 1. Microsoft Defender for Endpoint / Sentinel (KQL)

### 1.1 Settings Handler Loads with Certificate Context

`DeviceImageLoadEvents` does not expose `SignatureStatus` or `Signer`. Join certificate observations by device and SHA-1 instead. Missing certificate telemetry is unknown trust, and `IsTrusted` does not establish Microsoft authorship.

```kql
let certificates = DeviceFileCertificateInfo
| where Timestamp > ago(30d)
| summarize arg_max(Timestamp, *) by DeviceId, SHA1
| project DeviceId, SHA1, IsSigned, IsTrusted, Signer;
DeviceImageLoadEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "SystemSettings.exe"
| where FolderPath startswith @"C:\Windows\System32\"
| where FileName contains "Handlers" and FileName endswith ".dll"
| join kind=leftouter certificates on DeviceId, SHA1
| where isnull(IsSigned) or IsSigned == false or IsTrusted == false
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, SHA1, SHA256, IsSigned, IsTrusted, Signer
```

### 1.2 File Modification / Backup Pattern on `*Handlers*.dll` in `System32`

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath =~ @"C:\Windows\System32"
| where FileName contains "Handlers" and FileName endswith ".dll"
| where ActionType in ("FileCreated", "FileRenamed", "FileModified")
| project Timestamp, DeviceName, ActionType, FileName, PreviousFileName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA256
```

### 1.3 `SystemSettings.exe` Outbound Network Connections to Non-Microsoft Endpoints

```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "SystemSettings.exe"
| where RemoteUrl !endswith ".microsoft.com"
  and RemoteUrl !endswith ".windowsupdate.com"
  and RemoteUrl !endswith ".msn.com"
  and RemoteIPType != "Loopback"
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessCommandLine
```

### 1.4 Unexpected Child Process Spawned by `SystemSettings.exe`

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "SystemSettings.exe"
| where FileName !in~ ("SystemSettings.exe", "RuntimeBroker.exe", "SettingSyncHost.exe", "msedge.exe", "chrome.exe", "firefox.exe", "ApplicationFrameHost.exe")
| project Timestamp, DeviceName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessCommandLine, AccountName
```

---

## 2. Elastic Security / EQL

```eql
sequence by host.id with maxspan=2m
  [file where event.action in ("creation", "rename") and file.path : "C:\\Windows\\System32\\*Handlers*.dll"]
  [library where process.name : "SystemSettings.exe" and dll.code_signature.trusted == false]
```

---

## 3. Sysmon Event IDs Summary

| Sysmon ID | Signal | Why It Catches Ghost-State SHS |
|---|---|---|
| **11** (FileCreate) | Creation of `*_real.dll` or replacement `*Handlers*.dll` in `System32` | Catches installation even when no registry Run key or task exists |
| **7** (ImageLoad) | `SystemSettings.exe` loading an unsigned or non-Microsoft `*Handlers*.dll` | Requires Event ID 7 enabled and a matching load captured |
| **3** (NetworkConnect; hunting only) | `SystemSettings.exe` downloading payloads over HTTP/HTTPS | Directly exposes payload staging after user click |
| **1** (ProcessCreate) | `ParentImage` ending in `\SystemSettings.exe` spawning arbitrary binaries | Triage child processes against normal Settings behavior |

Schema references: [DeviceImageLoadEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table) · [DeviceFileCertificateInfo](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table).

## Coverage and triage

These are starting queries, not validated production alerts. Defender tables must be available in your workspace; Sentinel needs the corresponding Defender data connection. Elastic requires file and library events with ECS code-signature fields. Sysmon event coverage depends on configuration and retention. Servicing, vendor modules, and links opened by Settings can produce legitimate matches. The domain exclusions in query 1.3 are a triage aid, not a trust decision.
