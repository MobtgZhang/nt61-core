"""Check the shipping WOW64 NT 6.1 service table against Win7 SP1 identities."""
import pathlib
import re
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]

class Wow64Services(unittest.TestCase):
    def test_distinct_nt61_services_and_argument_metadata(self):
        src = (ROOT / 'crates/subsystems/wow64/src/wow64/ssd.rs').read_text()
        constants = {key: int(value, 16) for key, value in re.findall(r'pub const (NT_\w+): ULONG32 = (0x[0-9A-Fa-f_]+);', src)}
        expected = {'NT_ALLOCATE_VIRTUAL_MEMORY': 0x13, 'NT_CLOSE': 0x32,
                    'NT_CREATE_PROCESS': 0x4f, 'NT_OPEN_PROCESS': 0xbe,
                    'NT_TERMINATE_PROCESS': 0x172, 'NT_WAIT_FOR_SINGLE_OBJECT': 0x187,
                    'NT_QUERY_INFORMATION_PROCESS': 0xea, 'NT_QUERY_SYSTEM_TIME': 0x107}
        for name, number in expected.items():
            self.assertEqual(constants[name], number, name)
        values = list(constants.values())
        self.assertEqual(len(values), len(set(values)), 'different NT services must not overwrite one another')
        self.assertNotIn('register_base_service(service_number, handler, 0)', src,
                         'replacing a thunk must preserve its argument byte count')

if __name__ == '__main__': unittest.main()
