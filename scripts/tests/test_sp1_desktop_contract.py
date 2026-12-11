"""Missing or malformed modules must produce a failing, usable audit report.

Synthetic PE surfaces isolate report behavior; this is not original SP1 evidence.
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('desktop_contract', ROOT / 'scripts/audit-sp1-desktop-contract.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class IncompleteDesktopContract(unittest.TestCase):
    def run_audit(self, absent=(), malformed=()):
        with tempfile.TemporaryDirectory(prefix='nt61-contract-') as directory:
            base = Path(directory)
            repo, reference = base / 'repo', base / 'reference/System32'
            system32 = base / 'output/Windows/System32'
            metadata = repo / 'docs/desktop/baselines/win7-sp1-window-placement'
            metadata.mkdir(parents=True)
            reference.mkdir(parents=True)
            system32.mkdir(parents=True)
            (system32.parent / 'SysWOW64').mkdir()
            (reference.parent / 'SysWOW64').mkdir()
            modules = {name: {'sha256': 'reference', 'selected_exports': {}}
                       for name in ('ntdll.dll', 'user32.dll', 'gdi32.dll', 'uxtheme.dll',
                                    'dwmapi.dll', 'shell32.dll', 'ole32.dll', 'oleaut32.dll')}
            modules['user32.dll']['selected_exports'] = {'GetSystemMetrics': 1893}
            (metadata / 'pe-scaffold-exports.json').write_text(json.dumps({'modules': modules}))
            (metadata / 'pe-headers.json').write_text(json.dumps({'modules': {'x64': {}, 'x86': {}}}))
            for name in set(modules) | {'imageres.dll'}:
                if name not in absent:
                    (system32 / name).write_bytes(b'synthetic marker')

            def surface(path):
                if path.parent == system32 and path.name in malformed:
                    raise audit.pefile.PEFormatError('synthetic malformed PE')
                exports = {'GetSystemMetrics': 1893} if path.name == 'user32.dll' else {}
                if path.name == 'dxgi.dll':
                    exports = {'CreateDXGIFactory': 1, 'CreateDXGIFactory1': 2}
                native = ['RtlAllocateHeap', 'RtlFreeHeap', 'RtlInitUnicodeString', 'NtClose']
                return {'sha256': 'reference', 'machine': 0x8664, 'subsystem': 3,
                        'os_version': [6, 1], 'subsystem_version': [6, 1],
                        'export_directory': [0, 0], 'named_exports': exports,
                        'imports': {'ntdll.dll': native}}

            output = base / 'report.json'
            args = ['audit', '--reference-system32', str(reference), '--system32', str(system32), '--output', str(output)]
            with patch.object(audit, 'ROOT', repo), patch.object(audit, 'sha', return_value='reference'), \
                 patch.object(audit, 'surface', side_effect=surface), \
                 patch.object(audit, 'EXPECTED', dict.fromkeys(audit.EXPECTED, 'reference')), \
                 patch.object(audit.sys, 'argv', args), contextlib.redirect_stdout(io.StringIO()):
                result = audit.main()
            return result, json.loads(output.read_text())

    def test_absent_resources_are_reported_without_losing_delivered_exports(self):
        result, report = self.run_audit(absent=('uxtheme.dll', 'shell32.dll', 'imageres.dll'))
        self.assertEqual(result, 1)
        self.assertFalse(report['passed'])
        self.assertFalse(report['all_selected_exports_present'])
        self.assertEqual(report['missing_selected_modules'], ['imageres.dll', 'shell32.dll', 'uxtheme.dll'])
        self.assertEqual(report['generated']['user32.dll']['named_exports']['GetSystemMetrics'], 1893)

    def test_malformed_module_is_distinct_from_an_absent_module(self):
        result, report = self.run_audit(malformed=('user32.dll',))
        self.assertEqual(result, 1)
        self.assertFalse(report['passed'])
        self.assertEqual(report['missing_selected_modules'], [])
        self.assertIn('user32.dll', report['invalid_selected_modules'])
        self.assertEqual(report['missing_selected_exports']['user32.dll'], ['GetSystemMetrics'])

    def test_complete_synthetic_surface_can_pass(self):
        result, report = self.run_audit()
        self.assertEqual(result, 0)
        self.assertTrue(report['passed'])
        self.assertEqual(report['missing_selected_modules'], [])
        self.assertEqual(report['invalid_selected_modules'], {})


if __name__ == '__main__':
    unittest.main()
