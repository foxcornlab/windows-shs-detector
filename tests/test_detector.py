import contextlib
import io
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import shs_detect as detector


def pe(magic=0x20B):
    """Small inert PE fixture: one raw section and no executable payload."""
    data = bytearray(1024)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 128)
    data[128:132] = b'PE\0\0'
    size = 240 if magic == 0x20B else 224
    struct.pack_into('<HHIIIHH', data, 132, 0x8664, 1, 0, 0, 0, size, 0)
    struct.pack_into('<H', data, 152, magic)
    struct.pack_into('<I', data, 152 + (108 if magic == 0x20B else 92), 16)
    struct.pack_into('<IIII', data, 152 + size + 8, 512, 4096, 512, 512)
    return data


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.dll = self.root / 'MusUpdateHandlers.dll'
        self.dll.write_bytes(pe())

    def test_both_pe_formats(self):
        for magic in (0x10B, 0x20B):
            self.dll.write_bytes(pe(magic))
            self.assertTrue(detector.analyze_pe(self.dll)['valid_pe'])

    def test_invalid_headers_are_findings(self):
        for data in (b'not a PE', pe()[:200], pe(0x123)):
            self.dll.write_bytes(data)
            report = detector.scan_directory(self.root)
            self.assertIn('INVALID_PE', [f['type'] for f in report['findings']])
            self.assertEqual(report['verdict'], 'DETECTED')

    def test_certificate_absence_is_not_unsigned_verdict(self):
        report = detector.scan_directory(self.root)
        self.assertEqual(report['verdict'], 'SUSPICIOUS')
        self.assertEqual(report['findings'][0]['type'], 'MISSING_EMBEDDED_CERTIFICATE')

    def test_string_is_not_export(self):
        self.dll.write_bytes(pe() + b'GetSetting\0')
        self.assertFalse(detector.analyze_pe(self.dll)['has_getsetting'])

    def test_virtual_tail_has_no_file_offset(self):
        self.assertIsNone(detector.rva_to_offset(0x1300, [(0x1000, 0x1000, 0x200, 0x400)]))

    def test_export_name_and_forwarder(self):
        for magic in (0x10B, 0x20B):
            data = pe(magic)
            dd = 152 + (112 if magic == 0x20B else 96)
            struct.pack_into('<II', data, dd, 0x1000, 0x180)
            struct.pack_into('<IIHHIIIIIII', data, 512, 0, 0, 0, 0, 0, 1, 1, 1, 0x1040, 0x1044, 0x1048)
            struct.pack_into('<I', data, 576, 0x1080)
            struct.pack_into('<I', data, 580, 0x1060)
            struct.pack_into('<H', data, 584, 0)
            data[608:619] = b'GetSetting\0'
            forward = b'MusUpdateHandlers_real.GetSetting\0'
            data[640:640 + len(forward)] = forward
            self.dll.write_bytes(data)
            result = detector.analyze_pe(self.dll)
            self.assertTrue(result['has_getsetting'])
            self.assertEqual(result['forwarded_exports'][0]['target'], 'MusUpdateHandlers_real.GetSetting')

    def test_empty_scan_fails(self):
        self.dll.unlink()
        with self.assertRaises(ValueError):
            detector.scan_directory(self.root)

    def test_baseline_new_modified_missing_and_case(self):
        baseline = self.root / 'baseline.json'
        other = self.root / 'OtherHandlers.dll'
        other.write_bytes(pe())
        detector.scan_directory(self.root, baseline_save=baseline)
        self.assertFalse(any(f['type'].startswith('BASELINE_') for f in detector.scan_directory(self.root, baseline_compare=baseline)['findings']))
        self.dll.rename(self.root / 'MUSUPDATEHANDLERS.DLL')
        self.assertFalse(any(f['type'].startswith('BASELINE_') for f in detector.scan_directory(self.root, baseline_compare=baseline)['findings']))
        other.unlink()
        (self.root / 'MUSUPDATEHANDLERS.DLL').write_bytes(pe() + b'changed')
        (self.root / 'NewHandlers.dll').write_bytes(pe())
        types = {f['type'] for f in detector.scan_directory(self.root, baseline_compare=baseline)['findings']}
        self.assertTrue({'BASELINE_DRIFT_NEW', 'BASELINE_DRIFT_MODIFIED', 'BASELINE_DRIFT_MISSING'} <= types)

    def test_baseline_input_cannot_be_overwritten(self):
        baseline = self.root / 'baseline.json'
        baseline.write_text('original')
        with self.assertRaises(ValueError):
            detector.scan_directory(self.root, baseline_compare=baseline, baseline_save=baseline)
        self.assertEqual(baseline.read_text(), 'original')

    def test_bad_baseline_does_not_save_output(self):
        baseline = self.root / 'baseline.json'
        output = self.root / 'new.json'
        for value in ({}, [], [{'name': 'a', 'sha256': 'wrong'}]):
            baseline.write_text(json.dumps(value))
            with self.assertRaises(ValueError):
                detector.scan_directory(self.root, baseline_compare=baseline, baseline_save=output)
            self.assertFalse(output.exists())

    def test_cli_errors_are_nonzero_without_traceback(self):
        with mock.patch.object(sys, 'argv', ['shs_detect.py', '--system32', str(self.root / 'missing')]):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(detector.main(), 1)
        self.assertIn('Scan failed:', err.getvalue())
        self.assertNotIn('Traceback', err.getvalue())

    def test_unreadable_file_fails_instead_of_clean(self):
        with mock.patch.object(Path, 'read_bytes', side_effect=PermissionError('fixture')):
            with self.assertRaises(PermissionError):
                detector.scan_directory(self.root)


@unittest.skipUnless(shutil.which('pwsh'), 'PowerShell 7 not installed')
class PowerShellTests(unittest.TestCase):
    def test_named_sysmon_fields_and_single_record_baseline(self):
        repo = Path(__file__).resolve().parents[1]
        result = subprocess.run(['pwsh', '-NoProfile', '-File', str(repo / 'tests' / 'test-powershell.ps1')], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
