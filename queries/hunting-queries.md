# Threat-Hunting Queries: Settings Handler Substitution (SHS)

**Author:** Vineeth Kumar (Foxcorn Lab)  
**Antecedent technique:** 0x12 Dark Development (S12) — [blog](https://blog.0x12darkdev.net/posts/fake-windows-update-injector) · [PoC](https://github.com/S12cybersecurity/FakeWindowsUpdateInjector)

---

## 1. Microsoft Defender for Endpoint / Sentinel (KQL)

### 1.1 Unsigned or Non-Microsoft Module Loaded by `SystemSettings.exe`

```kql
DeviceImageLoadEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "SystemSettings.exe"
| where FolderPath startswith @"C:\Windows\System32\"
| where SignatureStatus != "Valid" or Signer !contains "Microsoft"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, SHA256, SignatureStatus, Signer
```

### 1.2 File Modification / Backup Pattern on `*Handlers*.dll` in `System32`

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath =~ @"C:\Windows\System32"
| where FileName has "Handlers" and FileName endswith ".dll"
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
| **7** (ImageLoad) | `SystemSettings.exe` loading an unsigned or non-Microsoft `*Handlers*.dll` | Fires every time the user opens the proxied Settings page, even post-reboot |
| **3** (NetworkConnect) | `SystemSettings.exe` downloading payloads over HTTP/HTTPS | Directly exposes payload staging after user click |
| **1** (ProcessCreate) | `ParentImage` ending in `\SystemSettings.exe` spawning arbitrary binaries | High-confidence execution signal |
