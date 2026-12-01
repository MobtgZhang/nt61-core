"""Prevent configured CPU counts from passing as actual AP startup."""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('smp_boot', ROOT / 'scripts/test-smp-boot.py')
smp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smp)


class SmpBootEvidence(unittest.TestCase):
    def test_count_without_application_processors_fails(self):
        self.assertFalse(smp.verify_serial('[SMP] enumerated=4\n[SMP] cpu_count=4\n', 4)['passed'])

    def test_duplicate_cpu_does_not_replace_missing_cpu(self):
        serial = '[SMP] enumerated=4\n[SMP] cpu_count=4\n' + ''.join(
            f'[SMP] online cpu={cpu}\n' for cpu in [1, 2, 2])
        serial += ''.join(f'[SCHED] AP idle enter cpu=0x{cpu:x} pending=0\n' for cpu in [1, 2, 3])
        self.assertFalse(smp.verify_serial(serial, 4)['passed'])

    def test_online_cpu_without_scheduler_entry_fails(self):
        serial = '[SMP] enumerated=4\n[SMP] cpu_count=4\n' + ''.join(
            f'[SMP] online cpu={cpu}\n' for cpu in [1, 2, 3])
        self.assertFalse(smp.verify_serial(serial, 4)['passed'])

    def test_out_of_order_actual_online_processors_pass(self):
        serial = '[SMP] enumerated=4\n[SMP] cpu_count=4\n' + ''.join(
            f'[SMP] online cpu={cpu}\n' for cpu in [3, 1, 2])
        serial += ''.join(f'[SCHED] AP idle enter cpu=0x{cpu:x} pending=0\n' for cpu in [2, 3, 1])
        self.assertTrue(smp.verify_serial(serial, 4)['passed'])

    def test_bsp_snapshot_requires_the_complete_scheduler_count(self):
        serial = '[SMP] enumerated=4\n[SMP] cpu_count=4\n' + ''.join(
            f'[SMP] online cpu={cpu}\n' for cpu in [1, 2, 3])
        self.assertFalse(smp.verify_serial(serial + '[SMP] scheduler_ap_count=2\n', 4)['passed'])
        self.assertTrue(smp.verify_serial(serial + '[SMP] scheduler_ap_count=3\n', 4)['passed'])


if __name__ == '__main__':
    unittest.main()
