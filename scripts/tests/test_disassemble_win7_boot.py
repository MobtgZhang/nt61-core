import importlib.util
from pathlib import Path
import sys
import unittest

DIRECTORY = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("disassemble_win7_boot", DIRECTORY / "disassemble-win7-boot.py")
DISASM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DISASM)
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_compare_win7_boot import minimal_pe
import pefile


class BootDisassemblyTests(unittest.TestCase):
    def test_virtual_zero_fill_is_not_reported_as_original_bytes(self):
        data = minimal_pe()
        pe = pefile.PE(data=bytes(data), fast_load=True)
        pe.sections[0].Misc_VirtualSize = 0x400
        self.assertIsNone(DISASM.source_region(pe, data, 0x1300, 512))
        self.assertEqual(DISASM.source_region(pe, data, 0x1100, 512), (0x300, 0x100))
        pe.close()

    def test_static_decoder_records_exact_byte_offsets_and_stops_at_limit(self):
        data = minimal_pe()
        data[0x200:0x205] = b"\x48\x89\xe5\x90\xc3"
        pe = pefile.PE(data=bytes(data), fast_load=True)
        region = DISASM.decode_region(pe, data, 0x1000, "entry", instruction_limit=2, byte_limit=5)
        self.assertEqual(region["source_bytes"], "4889e590c3")
        self.assertEqual(len(region["instructions"]), 2)
        self.assertEqual(region["instructions"][0]["mnemonic"], "mov")
        self.assertEqual(region["instructions"][0]["file_offset"], 0x200)
        self.assertEqual(region["instructions"][1]["file_offset"], 0x203)
        self.assertEqual(region["instructions"][1]["rva"], 0x1003)
        self.assertEqual(region["unclaimed_remainder_bytes"], 1)
        self.assertTrue(region["stopped_by_instruction_limit"])
        pe.close()

    def test_absent_file_backing_is_explicit(self):
        data = minimal_pe()
        pe = pefile.PE(data=bytes(data), fast_load=True)
        region = DISASM.decode_region(pe, data, 0x3000, "absent")
        self.assertEqual(region["status"], "no_file_backed_bytes")
        self.assertEqual(region["instructions"], [])
        pe.close()


if __name__ == "__main__":
    unittest.main()
