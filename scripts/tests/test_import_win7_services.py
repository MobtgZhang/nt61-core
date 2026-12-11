"""Generated service strings must compile as Rust and preserve resource bytes."""
import importlib.util
import csv
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('service_import', ROOT / 'scripts/import-win7-services.py')
IMPORTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IMPORTER)


class InstalledCaptureValidation(unittest.TestCase):
    def fixture(self, root):
        for name in ['SYSTEM', 'SOFTWARE', 'drivers.csv', 'network.clixml', 'capture.log',
                     'COMPLETE.txt', 'Autounattend.xml', 'collect.ps1']:
            (root / name).write_text(name)
        (root / 'operating-system.clixml').write_text(
            '<Objs xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj><MS>'
            '<S N="Caption">Microsoft Windows 7 Ultimate</S><S N="OSArchitecture">64-bit</S>'
            '<S N="Version">6.1.7601</S><S N="BuildNumber">7601</S>'
            '<U32 N="ServicePackMajorVersion">1</U32></MS></Obj></Objs>')
        self.write_services(root, ['EventLog'])
        return [dict(name='EventLog', type=0x20)]

    def write_services(self, root, names):
        with (root / 'services.csv').open('w', encoding='utf-8-sig', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=['Name', 'State'])
            writer.writeheader()
            writer.writerows(dict(Name=name, State='Running') for name in names)

    def test_capture_requires_exact_hive_service_set_and_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records = self.fixture(root)
            capture = IMPORTER.installed_capture(root, root / 'SYSTEM', records)
            self.assertEqual(capture['services'], [dict(Name='EventLog', State='Running')])
            self.assertIn('SYSTEM', capture['file_sha256'])
            for names in [[], ['EventLog', 'InventedSvc'], ['EventLog', 'eventlog']]:
                self.write_services(root, names)
                with self.assertRaises(ValueError):
                    IMPORTER.installed_capture(root, root / 'SYSTEM', records)
            self.write_services(root, ['EventLog'])
            (root / 'ERROR.txt').write_text('failed')
            with self.assertRaises(ValueError):
                IMPORTER.installed_capture(root, root / 'SYSTEM', records)

    def test_wrong_os_and_different_hive_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records = self.fixture(root)
            (root / 'different-system').write_text('other installation')
            with self.assertRaises(ValueError):
                IMPORTER.installed_capture(root, root / 'different-system', records)
            path = root / 'operating-system.clixml'
            path.write_text(path.read_text().replace('6.1.7601', '6.1.7600'))
            with self.assertRaises(ValueError):
                IMPORTER.installed_capture(root, root / 'SYSTEM', records)


@unittest.skipUnless(shutil.which('rustc'), 'Requires rustc')
class ServiceStringGeneration(unittest.TestCase):
    def test_resource_controls_and_literal_unicode_escape_roundtrip(self):
        value = '中文\0\x01\n\t"\\ literal \\u0000'
        record = dict(name=value, display_name=value, image_path=value, account=value,
                      group=value, service_dll=value, dependencies=[value],
                      dependency_groups=[value], type=1, start=3, error_control=1,
                      delayed_auto_start=False)
        generated = IMPORTER.generate([record])
        literal = generated.split('name: ', 1)[1].split(', display_name:', 1)[0]
        source = 'fn main() { print!("{}", ' + literal + '); }'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'main.rs').write_text(source)
            subprocess.run(['rustc', str(root / 'main.rs'), '-o', str(root / 'probe')], check=True)
            self.assertEqual(subprocess.check_output([str(root / 'probe')]), value.encode())


if __name__ == '__main__':
    unittest.main()
