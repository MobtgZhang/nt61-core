import importlib.util
import pathlib
import unittest
from unittest.mock import Mock


spec = importlib.util.spec_from_file_location(
    'guest_fixtures', pathlib.Path(__file__).resolve().parents[1] / 'test-guest-programs.py'
)
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)


class GuestExitRecord(unittest.TestCase):
    prefix = b'[PE] Guest exited C:\\tests\\btl32.exe:'
    trace = (b'[SCHED-SWITCH] n=0x0000000000000055 cur=0x000000021C70F360 '
             b'next=0x000000021B6C85C0 nrsp=0x000000021E902500\r\n')

    def test_accepts_complete_exit_with_interleaved_scheduler_traces(self):
        self.assertTrue(fixtures.guest_exited(self.prefix + b' 37\r\n', 'btl32', 37))
        serial = b'old log line\r\n' + self.prefix + self.trace * 2 + b' 37\r\n'
        self.assertTrue(fixtures.guest_exited(serial, 'btl32', 37))
        middle = len(self.prefix) - 8
        serial = self.prefix[:middle] + self.trace + self.prefix[middle:] + b' 37\r\n'
        self.assertTrue(fixtures.guest_exited(serial, 'btl32', 37))

    def test_rejects_wrong_guest_incomplete_exit_and_unrelated_output(self):
        for tail in (b' 37', b' 370\r\n', b' 0\r\n', b'\r\n 37\r\n', b'[PE] other output\r\n 37\r\n'):
            with self.subTest(tail=tail):
                self.assertFalse(fixtures.guest_exited(self.prefix + self.trace + tail, 'btl32', 37))
        self.assertFalse(fixtures.guest_exited(self.prefix + b' 37\r\n', 'btl64', 37))

    def test_file_security_failure_reports_step_and_last_error(self):
        code = fixtures.FILE_FIXTURE_ERROR | (3 << 16) | 1338
        record = self.prefix + self.trace + f' {code} [run=1]\r\n'.encode()
        self.assertEqual(fixtures.file_fixture_error(record, 'btl32'),
                         {'exit_code': code, 'win32_step': 3, 'last_error': 1338})
        self.assertIsNone(fixtures.file_fixture_error(record, 'btl64'))
        self.assertIsNone(fixtures.file_fixture_error(record[:-1], 'btl32'))
        self.assertIsNone(fixtures.file_fixture_error(self.prefix + b' 37\r\n', 'btl32'))

    def test_execution_context_must_belong_to_the_unique_terminal_run(self):
        context = (b'[PE] Context C:\\tests\\btl32.exe: pe_machine=014C guest_abi=pe32 '
                   b'host_arch=x86_64 backend=btl pid=2 tid=8192 [run=6]\r\n')
        terminal = self.prefix + self.trace + b' 37 [run=6]\r\n'
        expected = {'pe_machine': '014C', 'guest_abi': 'pe32', 'host_arch': 'x86_64',
                    'backend': 'btl', 'pid': 2, 'tid': 8192, 'run_id': 6}
        self.assertEqual(fixtures.guest_run_context(context + terminal, 'btl32', 37), expected)
        self.assertIsNone(fixtures.guest_run_context(context.replace(b'run=6', b'run=7') + terminal, 'btl32', 37))
        self.assertIsNone(fixtures.guest_run_context(context + terminal * 2, 'btl32', 37))
        self.assertIsNone(fixtures.guest_run_context(context * 2 + terminal, 'btl32', 37))

    def test_translation_requires_two_positive_counts_and_a_complete_record(self):
        prefix = b'[PE] Translation C:\\tests\\btl32.exe:'
        serial = prefix + b' native=71' + self.trace.lower() + b' interpreted=207\r\n'
        self.assertEqual(fixtures.guest_translation(serial, 'btl32'),
                         {'native': 71, 'interpreted': 207})
        self.assertIsNone(fixtures.guest_translation(serial, 'btl64'))
        self.assertIsNone(fixtures.guest_translation(serial[:-1], 'btl32'))
        self.assertIsNone(fixtures.guest_translation(serial + serial, 'btl32'))
        self.assertIsNone(fixtures.guest_translation(serial.replace(b'=71', b'=0'), 'btl32'))

    def test_account_gate_requires_authentication_before_desktop_or_pe_probes(self):
        calls = []
        accounts = Mock()
        accounts.AUTHENTICATED = '[LOGON] interactive session 1 authenticated'
        accounts.wait_for_marker.side_effect = lambda *_: calls.append('authenticated')
        accounts.wait_for_desktop.side_effect = lambda *_: calls.append('desktop')
        accounts.record_check.side_effect = lambda *args: calls.append(args[-2])
        records = []

        fixtures.confirm_standard_user_login(accounts, pathlib.Path('serial.log'), 1, object(), object(), records)
        self.assertEqual(calls, ['authenticated', 'desktop', 'alice-authenticated-before-pe-probes'])

        calls.clear()
        accounts.reset_mock()
        accounts.wait_for_marker.side_effect = RuntimeError('authentication missing')
        with self.assertRaisesRegex(RuntimeError, 'authentication missing'):
            fixtures.confirm_standard_user_login(accounts, pathlib.Path('serial.log'), 1, object(), object(), records)
        self.assertEqual(calls, [])
        accounts.wait_for_desktop.assert_not_called()
        accounts.record_check.assert_not_called()
