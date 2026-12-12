import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'installers', Path(__file__).resolve().parents[1] / 'test-windows-installers.py'
)
installers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installers)


class InstallerRunEvidence(unittest.TestCase):
    def test_scheduler_line_inserted_inside_terminal_run_identifier(self):
        path = r'C:\tests\setup.exe'
        scheduler = ('[SCHED-SWITCH] n=0x0000000000000007 cur=0x0000000028a03700 '
                     'next=0x00000000289eb180 nrsp=0x00000000349d61b8\r\n')
        run = f'[PE] Loading {path} [run=1]\r\n'
        terminal_prefix = f'[PE] Cannot execute {path}: import missing. [run='
        mixed = run + terminal_prefix + scheduler * 2
        self.assertEqual(installers.program_records(mixed + '1]', path), [run.strip()])
        self.assertEqual(installers.program_records(mixed + '1]\r\n', path),
                         [run.strip(), terminal_prefix + '1]'])

    def test_same_path_child_exit_does_not_complete_parent(self):
        path = r'C:\tests\setup.exe'
        serial = '\n'.join((
            f'[PE] Loading {path} [run=1]',
            f'[PE] Loading {path} [run=2]',
            '[PE] Child run=2 [run=1]',
            f'[PE] Guest exited {path}: 0 [run=2]',
            '[PE] Loading C:\\tests\\action.exe [run=3]',
            '[PE] Child run=3 [run=2]',
            f'[PE] Guest exited {path}: 0 [run=9]',
            '',
        ))
        parent = installers.program_records(serial, path)
        self.assertEqual(parent, [f'[PE] Loading {path} [run=1]', '[PE] Child run=2 [run=1]'])
        children = installers.child_records(serial, parent)
        self.assertEqual(set(children), {'2', '3'})
        self.assertEqual(children['3']['parent_run'], 2)
        self.assertIn(f'[PE] Guest exited {path}: 0 [run=2]', children['2']['records'])

    def test_only_late_terminal_record_for_the_captured_run_is_reported(self):
        path = r'C:\tests\setup.exe'
        launched = f'[PE] Loading {path} [run=1]'
        late = f'[PE] Guest execution fault in {path}: UnsupportedApi [run=1]'
        report = {'terminal_evidence_timeout': True, 'progress': [launched]}
        earlier = f'{launched}\n[PE] Guest exited {path}: 0 [run=2]\n'
        self.assertEqual(installers.terminal_after_capture(earlier, report), '')
        self.assertEqual(installers.terminal_after_capture(earlier + late + '\n', report), late)

    def test_child_links_can_arrive_in_reverse_order(self):
        outer = r'C:\tests\firefox.exe'
        serial = '\n'.join((
            f'[PE] Loading {outer} [run=1]',
            '[PE] Child run=3 [run=2]',
            '[PE] Child run=2 [run=1]',
            '[PE] Child run=2 [run=3]',
            '[PE] Child run=5 [run=4]',
            '',
        ))
        children = installers.child_records(serial, installers.program_records(serial, outer))
        self.assertEqual({run: child['parent_run'] for run, child in children.items()}, {'2': 1, '3': 2})

    def test_firefox_requires_successful_inner_setup_and_terminal_children(self):
        attempt = {'role': 'installer', 'exit_code': 0, 'child_runs': {}}
        self.assertFalse(installers.firefox_install_exited(attempt))
        path = r'C:\Temp\7z012\setup.exe'
        setup = {'records': [f'[PE] Loading {path} [run=2]']}
        attempt['child_runs']['2'] = setup
        self.assertFalse(installers.firefox_install_exited(attempt))
        setup['records'].append(f'[PE] Guest exited {path}: 2 [run=2]')
        self.assertFalse(installers.firefox_install_exited(attempt))
        setup['records'][-1] = f'[PE] Guest exited {path}: 0 [run=2]'
        self.assertTrue(installers.firefox_install_exited(attempt))
        attempt['child_runs']['3'] = {'records': ['[PE] Loading C:\\Temp\\action.exe [run=3]']}
        self.assertFalse(installers.firefox_install_exited(attempt))

    def test_timeout_reports_observations_without_inventing_exit(self):
        sample = '[PE] Progress setup.exe: retired={} pc=0x1234 runnable={} waiting={} suspended=0 [run=1]'
        baseline = installers.progress_sample(sample.format(716, 0, 1))
        self.assertEqual(installers.timeout_observation([baseline]), 'insufficient-progress-samples')
        for current, expected in (
            (sample.format(717, 1, 0), 'retiring-instructions'),
            (sample.format(716, 0, 1), 'no-runnable-thread-with-waiters'),
            (sample.format(716, 1, 0), 'runnable-without-observed-retirement'),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(installers.timeout_observation([baseline, installers.progress_sample(current)]), expected)

    def test_guest_limits_finish_capture_without_reporting_an_exit(self):
        path = r'C:\tests\setup.exe'
        for reason in ('instruction budget exceeded', 'wall-clock deadline exceeded'):
            with self.subTest(reason=reason):
                terminal = f'[PE] Guest {reason} in {path}; console invocation stopped. [run=1]'
                self.assertEqual(installers.terminal_record([terminal]), terminal)
                self.assertIsNone(installers.exit_code(terminal, path))
        self.assertEqual(installers.exit_code(f'[PE] Guest exited {path}: 0 [run=1]', path), 0)
        self.assertEqual(installers.exit_code(f'[PE] Guest exited {path}: 2 [run=1]', path), 2)

    def test_progress_sample_accepts_old_records_and_mapped_thread_locations(self):
        self.assertEqual(installers.progress_sample('[PE] Progress setup.exe: retired=1 pc=0xFF'),
                         {'retired': 1, 'pc': 0xff})
        line = ('[PE] Progress setup.exe: retired=23 pc=0x601234 runnable=1 waiting=2 '
                'suspended=0 tid=8193 module=sample dll.dll rva=0x1234 [run=1]')
        self.assertEqual(installers.progress_sample(line),
                         {'retired': 23, 'pc': 0x601234, 'runnable': 1, 'waiting': 2,
                          'suspended': 0, 'tid': 8193, 'module': 'sample dll.dll', 'rva': 0x1234})

    def test_progress_sample_preserves_private_instruction_mapping(self):
        line = ('[PE] Progress setup.exe: retired=25 pc=0x21320005 runnable=1 waiting=0 '
                'suspended=0 tid=8192 mapping=private allocation_base=0x21320000 '
                'code=90E9FFFF0102 last_api=kernel32.dll!VirtualProtect [run=1]')
        self.assertEqual(installers.progress_sample(line),
                         {'retired': 25, 'pc': 0x21320005, 'runnable': 1, 'waiting': 0,
                          'suspended': 0, 'tid': 8192, 'mapping': 'private',
                          'allocation_base': 0x21320000, 'code': '90E9FFFF0102',
                          'last_api': 'kernel32.dll!VirtualProtect'})


if __name__ == '__main__':
    unittest.main()
