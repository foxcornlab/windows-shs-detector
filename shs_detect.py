#!/usr/bin/env python3
"""
Zero-dependency Windows Settings Handler Substitution (SHS) PE & System32 Detector (XEEA).
Inspects files without loading DLLs. Embedded certificate presence is not trust validation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROXY_APIS = (b"URLDownloadToFile", b"WinHttpOpen", b"ShellExecute", b"UpdateStatus3")
BACKUP_RE = re.compile(r".*handlers.*_real\.dll$", re.IGNORECASE)
HANDLER_RE = re.compile(r".*handlers.*\.dll$", re.IGNORECASE)
REAL_REF_RE = re.compile(rb"[A-Za-z0-9_.-]+_real\.(?:dll|[A-Za-z0-9_]+)", re.IGNORECASE)


def rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    """Translate an RVA into a raw file offset using PE section headers."""
    for vaddr, vsize, raw_size, raw_ptr in sections:
        span = min(vsize, raw_size) if vsize else raw_size
        if vaddr <= rva < vaddr + span:
            return raw_ptr + (rva - vaddr)
    return None


def read_cstr(buf: bytes, off: int, max_len: int = 256) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, off + max_len)
    if end == -1:
        end = min(len(buf), off + max_len)
    return buf[off:end].decode("ascii", errors="replace")


def analyze_pe(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()

    info: dict[str, Any] = {
        "name": path.name,
        "path": str(path),
        "sha256": sha256,
        "size": len(data),
        "valid_pe": False,
        "arch": "unknown",
        "has_authenticode_table": False,
        "cert_table_size": 0,
        "exports": [],
        "forwarded_exports": [],
        "has_getsetting": False,
        "real_dll_refs": [],
        "proxy_api_hits": [],
    }

    if len(data) < 0x40 or data[:2] != b"MZ":
        return info

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return info

    machine, num_sections, _, _, _, size_opt, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    if opt_off + size_opt > len(data) or size_opt < 2:
        return info

    magic = struct.unpack_from("<H", data, opt_off)[0]
    arch_map = {0x014C: "x86", 0x8664: "x86_64", 0xAA64: "aarch64"}
    info["arch"] = arch_map.get(machine, f"0x{machine:04x}")

    # Data directories start at offset 96 (PE32) or 112 (PE32+) inside OptionalHeader
    if magic == 0x10B and size_opt >= 104:
        dd_off = opt_off + 96
        num_rva_off = opt_off + 92
    elif magic == 0x20B and size_opt >= 120:
        dd_off = opt_off + 112
        num_rva_off = opt_off + 108
    else:
        return info

    num_rva = min(16, (opt_off + size_opt - dd_off) // 8, struct.unpack_from("<I", data, num_rva_off)[0])
    if num_sections == 0 or opt_off + size_opt + num_sections * 40 > len(data):
        return info
    info["valid_pe"] = True
    sec_off = opt_off + size_opt
    sections: list[tuple[int, int, int, int]] = []
    for i in range(num_sections):
        soff = sec_off + i * 40
        if soff + 40 > len(data):
            break
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, soff + 8)
        sections.append((vaddr, vsize, raw_size, raw_ptr))

    # Data Directory [4]: Security (Authenticode PKCS#7 certificate table)
    if num_rva > 4 and dd_off + 40 <= len(data):
        sec_file_off, sec_size = struct.unpack_from("<II", data, dd_off + 4 * 8)
        info["cert_table_size"] = sec_size
        info["has_authenticode_table"] = sec_file_off > 0 and sec_size > 0 and sec_file_off + sec_size <= len(data)

    # Data Directory [0]: Export Directory
    if num_rva > 0 and dd_off + 8 <= len(data):
        exp_rva, exp_size = struct.unpack_from("<II", data, dd_off)
        exp_off = rva_to_offset(exp_rva, sections) if exp_rva else None
        if exp_off is not None and exp_off + 40 <= len(data):
            _, _, _, _, _, _, num_funcs, num_names, addr_funcs_rva, addr_names_rva, addr_ords_rva = struct.unpack_from(
                "<IIHHIIIIIII", data, exp_off
            )
            funcs_off = rva_to_offset(addr_funcs_rva, sections)
            names_off = rva_to_offset(addr_names_rva, sections)
            ords_off = rva_to_offset(addr_ords_rva, sections)
            if funcs_off is not None and names_off is not None and ords_off is not None:
                for idx in range(min(num_names, 4096)):
                    if names_off + idx * 4 + 4 > len(data) or ords_off + idx * 2 + 2 > len(data):
                        break
                    name_rva = struct.unpack_from("<I", data, names_off + idx * 4)[0]
                    ord_idx = struct.unpack_from("<H", data, ords_off + idx * 2)[0]
                    name_file_off = rva_to_offset(name_rva, sections)
                    if name_file_off is None:
                        continue
                    exp_name = read_cstr(data, name_file_off)
                    if not exp_name:
                        continue
                    info["exports"].append(exp_name)
                    if exp_name == "GetSetting":
                        info["has_getsetting"] = True
                    if ord_idx < num_funcs and funcs_off + ord_idx * 4 + 4 <= len(data):
                        fn_rva = struct.unpack_from("<I", data, funcs_off + ord_idx * 4)[0]
                        if exp_rva <= fn_rva < exp_rva + exp_size:
                            fwd_off = rva_to_offset(fn_rva, sections)
                            fwd_target = read_cstr(data, fwd_off) if fwd_off is not None else ""
                            info["forwarded_exports"].append({"export": exp_name, "target": fwd_target})

    refs = {m.decode("ascii", errors="replace") for m in REAL_REF_RE.findall(data)}
    info["real_dll_refs"] = sorted(refs)
    info["proxy_api_hits"] = [api.decode("ascii") for api in PROXY_APIS if api in data]
    return info


def scan_directory(
    target_dir: Path,
    all_dlls: bool = False,
    baseline_compare: Path | None = None,
    baseline_save: Path | None = None,
) -> dict[str, Any]:
    if not target_dir.is_dir():
        raise FileNotFoundError(f"Directory not found: {target_dir}")

    dll_paths = sorted(
        p for p in target_dir.iterdir()
        if p.is_file() and (p.suffix.lower() == ".dll" if all_dlls else bool(HANDLER_RE.match(p.name)))
    )

    if not dll_paths:
        raise ValueError(f"No matching DLLs found in {target_dir}; check the path or use --all-dlls")
    if baseline_compare and baseline_save and baseline_compare.resolve() == baseline_save.resolve():
        raise ValueError("Baseline input and output must be different files")
    handlers = [analyze_pe(p) for p in dll_paths]
    findings: list[dict[str, Any]] = []

    for h in handlers:
        has_real_fwd = any("_real" in fx["target"].lower() for fx in h["forwarded_exports"]) or bool(h["real_dll_refs"])
        if not h["valid_pe"]:
            findings.append({"severity": "HIGH", "type": "INVALID_PE", "target": h["path"],
                             "detail": "Missing or truncated PE headers", "sha256": h["sha256"]})
        if h["valid_pe"] and not h["has_authenticode_table"]:
            sev = "CRITICAL" if (has_real_fwd or h["proxy_api_hits"]) else "MEDIUM"
            findings.append({
                "severity": sev,
                "type": "MISSING_EMBEDDED_CERTIFICATE",
                "target": h["path"],
                "detail": (
                    f"No embedded certificate table; catalog signing not checked (arch={h['arch']}, "
                    f"GetSetting={h['has_getsetting']}, forwarded={len(h['forwarded_exports'])})"
                ),
                "sha256": h["sha256"],
            })
        if has_real_fwd:
            findings.append({
                "severity": "CRITICAL" if not h["has_authenticode_table"] else "MEDIUM",
                "type": "FORWARDED_PROXY_EXPORT",
                "target": h["path"],
                "detail": f"References _real forwarder: {h['forwarded_exports'] or h['real_dll_refs']}",
                "sha256": h["sha256"],
            })

    # Hunt backup *_real.dll files inside target directory
    for p in sorted(target_dir.iterdir()):
        if p.is_file() and BACKUP_RE.match(p.name):
            findings.append({
                "severity": "CRITICAL",
                "type": "BACKUP_DLL_PRESENT",
                "target": str(p),
                "detail": "Co-located *_real.dll handler backup artifact present",
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            })

    # Check FakeKB staging path if target looks like <Root>/Windows/System32
    win_root = target_dir.parent.parent
    fakekb = win_root / "ProgramData" / "FakeKB"
    if (target_dir.name.casefold() == "system32"
            and target_dir.parent.name.casefold() == "windows" and fakekb.is_dir()):
        findings.append({
            "severity": "HIGH",
            "type": "STAGING_MARKER_DIR",
            "target": str(fakekb),
            "detail": "FakeKB staging directory detected",
            "sha256": "",
        })

    if baseline_compare is not None:
        base_data = json.loads(baseline_compare.read_text(encoding="utf-8"))
        if not isinstance(base_data, list) or not base_data or any(
            not isinstance(item, dict) or not isinstance(item.get("name"), str)
            or not isinstance(item.get("sha256"), str)
            or not re.fullmatch(r"[0-9a-fA-F]{64}", item["sha256"])
            for item in base_data
        ):
            raise ValueError("Baseline must be a nonempty Python baseline array with name and SHA-256 fields")
        base_map = {item["name"].casefold(): item["sha256"].lower() for item in base_data}
        if len(base_map) != len(base_data):
            raise ValueError("Baseline contains duplicate DLL names")
        current_names = {h["name"].casefold() for h in handlers}
        for name in sorted(base_map.keys() - current_names):
            findings.append({"severity": "HIGH", "type": "BASELINE_DRIFT_MISSING",
                             "target": str(target_dir / name), "detail": "Baseline DLL missing from scan",
                             "sha256": base_map[name]})
        for h in handlers:
            if h["name"].casefold() not in base_map:
                findings.append({
                    "severity": "HIGH",
                    "type": "BASELINE_DRIFT_NEW",
                    "target": h["path"],
                    "detail": "Handler DLL absent from baseline",
                    "sha256": h["sha256"],
                })
            elif base_map[h["name"].casefold()] != h["sha256"]:
                findings.append({
                    "severity": "CRITICAL",
                    "type": "BASELINE_DRIFT_MODIFIED",
                    "target": h["path"],
                    "detail": f"SHA-256 changed: {base_map[h['name'].casefold()]} -> {h['sha256']}",
                    "sha256": h["sha256"],
                })

    if baseline_save is not None:
        baseline_save.write_text(json.dumps(handlers, indent=2), encoding="utf-8")

    verdict = "CLEAN"
    if any(f["severity"] in ("CRITICAL", "HIGH") for f in findings):
        verdict = "DETECTED"
    elif findings:
        verdict = "SUSPICIOUS"

    return {
        "tool": "windows-shs-detector (XEEA)",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "scanned_directory": str(target_dir),
        "files_audited": len(handlers),
        "getsetting_handlers": sum(1 for h in handlers if h["has_getsetting"]),
        "verdict": verdict,
        "findings_count": len(findings),
        "findings": findings,
        "handlers": handlers,
    }


def main() -> int:
    default_sys32 = (
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        if os.name == "nt"
        else Path(".")
    )
    parser = argparse.ArgumentParser(description="Detect Windows Settings Handler Substitution (SHS) proxy DLLs.")
    parser.add_argument("--system32", type=Path, default=default_sys32, help="Path to Windows System32 (or extracted handler directory)")
    parser.add_argument("--all-dlls", action="store_true", help="Scan all *.dll instead of only *Handlers*.dll")
    parser.add_argument("--save-baseline", type=Path, help="Save SHA-256 handler baseline JSON")
    parser.add_argument("--compare-baseline", type=Path, help="Compare handlers against baseline JSON")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--out-file", type=Path, help="Write JSON report to file")
    args = parser.parse_args()

    try:
        report = scan_directory(
            args.system32,
            all_dlls=args.all_dlls,
            baseline_compare=args.compare_baseline,
            baseline_save=args.save_baseline,
        )
        if args.out_file:
            args.out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"Scan failed: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== Windows SHS Detector (XEEA) ===")
        print(f"Directory : {report['scanned_directory']} ({report['files_audited']} DLLs, {report['getsetting_handlers']} GetSetting)")
        print(f"Verdict   : {report['verdict']} ({report['findings_count']} finding(s))")
        for f in report["findings"]:
            print(f"  [{f['severity']}] {f['type']} -> {f['target']} | {f['detail']}")

    return 0 if report["verdict"] == "CLEAN" else 2


if __name__ == "__main__":
    raise SystemExit(main())
