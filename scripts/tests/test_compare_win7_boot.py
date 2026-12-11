import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("compare_win7_boot", Path(__file__).resolve().parents[1] / "compare-win7-boot.py")
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


def minimal_pe(machine=0x8664):
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, machine, 1, 0, 0, 0, 240, 0x22)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20b)
    struct.pack_into("<I", data, opt + 16, 0x1000)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", data, opt + 68, 1)
    struct.pack_into("<I", data, opt + 108, 16)
    section = opt + 240
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x100, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    data[0x200] = 0xc3
    return data


class BootAuditTests(unittest.TestCase):
    def inspect(self, data):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "kernel.exe"
            path.write_bytes(data)
            return AUDIT.inspect_pe(path)

    def test_valid_pe_identity_checksum_and_certificate_scope(self):
        result = self.inspect(minimal_pe())
        self.assertEqual(result["machine"], 0x8664)
        self.assertEqual(result["subsystem"], 1)
        self.assertEqual(result["file_size"], 0x400)
        self.assertEqual(result["structural_errors"], [])
        self.assertFalse(result["checksum_matches"])
        self.assertTrue(result["certificate_table"]["presence_only"])
        self.assertFalse(result["certificate_table"]["signature_verified"])
        self.assertEqual(len(result["sha256"]), 64)

    def test_fast_checksum_matches_independent_pefile_for_odd_and_even_files(self):
        import pefile
        for suffix in [b"", b"x", bytes(range(256)) * 3]:
            data = minimal_pe() + suffix
            struct.pack_into("<I", data, 0x98 + 64, 0x12345678)
            pe = pefile.PE(data=bytes(data), fast_load=True)
            self.assertEqual(AUDIT.pe_checksum(bytes(data), 0x98 + 64), pe.generate_checksum())
            pe.close()

    def test_section_ranges_are_checked_independently_of_pefile_warnings(self):
        data = minimal_pe()
        struct.pack_into("<I", data, 0x98 + 240 + 20, 0x300)
        struct.pack_into("<I", data, 0x98 + 240 + 8, 0x3000)
        result = self.inspect(data)
        self.assertIn("Section .text raw bytes outside file", result["structural_errors"])
        self.assertIn("Section .text outside image", result["structural_errors"])

    def test_export_targets_inside_directory_are_forwarders_and_must_be_valid(self):
        for target, expected_error in [(b"\1\0", True), (b"ntoskrnl.IoCompleteRequest\0", False)]:
            data = minimal_pe()
            struct.pack_into("<II", data, 0x98 + 112, 0x1000, 0x100)
            struct.pack_into("<IIIIIII", data, 0x200 + 12, 0x1050, 1, 1, 1, 0x1040, 0x1044, 0x1048)
            struct.pack_into("<II", data, 0x240, 0x1080, 0x1058)
            struct.pack_into("<H", data, 0x248, 0)
            data[0x250:0x258] = b"testdll\0"
            data[0x258:0x25e] = b"Entry\0"
            data[0x280:0x280 + len(target)] = target
            result = self.inspect(data)
            self.assertEqual(result["exports"][0]["forwarder"], target[:-1].decode())
            self.assertEqual("Invalid export forwarder for Entry" in result["structural_errors"], expected_error)

    def test_certificate_range_is_file_offset_not_rva(self):
        data = minimal_pe()
        struct.pack_into("<II", data, 0x98 + 112 + 4 * 8, 0x3f0, 0x40)
        result = self.inspect(data)
        self.assertIn("Certificate table outside file", result["structural_errors"])
        self.assertEqual(result["certificate_table"]["file_offset"], 0x3f0)

    def test_virtual_header_overlap_and_misaligned_rva_are_errors(self):
        data = minimal_pe()
        struct.pack_into("<I", data, 0x98 + 240 + 12, 0x190)
        errors = self.inspect(data)["structural_errors"]
        self.assertIn("Section .text virtual extent overlaps headers", errors)
        self.assertIn("Section .text RVA is not SectionAlignment aligned", errors)

    def test_actual_virtual_extents_overlap_but_raw_padding_is_not_virtual(self):
        data = minimal_pe()
        data.extend(bytes(0x200))
        struct.pack_into("<H", data, 0x86, 2)
        section = 0x98 + 240 + 40
        data[section:section + 8] = b".data\0\0\0"
        struct.pack_into("<IIII", data, section + 8, 0x100, 0x1080, 0x200, 0x400)
        struct.pack_into("<I", data, section + 36, 0xc0000040)
        errors = self.inspect(data)["structural_errors"]
        self.assertIn("Section .data virtual extent overlaps section .text", errors)
        struct.pack_into("<I", data, section + 12, 0x1100)
        errors = self.inspect(data)["structural_errors"]
        self.assertFalse(any("virtual extent overlaps section" in error for error in errors))

    def test_alignment_rules_and_header_table_extent(self):
        data = minimal_pe()
        struct.pack_into("<I", data, 0x98 + 36, 0x300)
        struct.pack_into("<I", data, 0x98 + 60, 0x180)
        errors = self.inspect(data)["structural_errors"]
        self.assertIn("FileAlignment is not a power of two within 512..65536 (or matching low SectionAlignment)", errors)
        self.assertIn("Section table exceeds SizeOfHeaders", errors)
        self.assertIn("SizeOfHeaders is not FileAlignment aligned", errors)

    def test_matching_low_alignment_is_allowed_by_pe_format(self):
        data = minimal_pe()
        struct.pack_into("<II", data, 0x98 + 32, 0x20, 0x20)
        errors = self.inspect(data)["structural_errors"]
        self.assertFalse(any("Alignment" in error for error in errors))

    def test_headers_and_entry_must_fit_image(self):
        data = minimal_pe()
        struct.pack_into("<I", data, 0x98 + 60, 0x3000)
        struct.pack_into("<I", data, 0x98 + 16, 0x2000)
        errors = self.inspect(data)["structural_errors"]
        self.assertIn("SizeOfHeaders exceeds file or mapped image", errors)
        self.assertIn("Entry point outside image", errors)

    def test_name_matching_is_case_sensitive_module_names_are_not(self):
        original = {"machine": 0x8664, "imports": [{"kind": "normal", "module": "NTOSKRNL.EXE", "symbols": [
            {"name": "IoCompleteRequest", "ordinal": None}, {"name": "iocompleterequest", "ordinal": None},
            {"name": None, "ordinal": 7}, {"name": None, "ordinal": 8}]}]}
        providers = {"ntoskrnl.exe": {"machine": 0x8664, "exports": [
            {"name": "IoCompleteRequest", "ordinal": 7, "forwarder": "other.Export"}]}}
        coverage = AUDIT.import_coverage(original, providers)
        self.assertEqual(coverage["matched_count"], 2)
        self.assertEqual(coverage["missing_count"], 2)
        self.assertEqual(coverage["modules"][0]["missing"], ["iocompleterequest", "#8"])
        self.assertEqual(coverage["modules"][0]["forwarded"], [
            {"import": "IoCompleteRequest", "target": "other.Export"},
            {"import": "#7", "target": "other.Export"}])
        self.assertIn("no ABI", coverage["scope"])

    def test_missing_provider_does_not_match_unnamed_import(self):
        source = {"machine": 0x8664, "imports": [{"kind": "normal", "module": "hal.dll", "symbols": [{"name": None, "ordinal": 1}]}]}
        result = AUDIT.import_coverage(source, {})
        self.assertFalse(result["modules"][0]["provider_present"])
        self.assertEqual(result["matched_count"], 0)
        self.assertEqual(result["modules"][0]["missing"], ["#1"])

    def test_wrong_machine_does_not_satisfy_any_import(self):
        source = {"machine": 0xAA64, "imports": [{"kind": "normal", "module": "ntoskrnl.exe", "symbols": [
            {"name": "RtlLengthSid", "ordinal": None}, {"name": None, "ordinal": 1516}]}]}
        providers = {"ntoskrnl.exe": {"machine": 0x8664, "exports": [
            {"name": "RtlLengthSid", "ordinal": 1516}]}}
        row = AUDIT.import_coverage(source, providers)["modules"][0]
        self.assertTrue(row["provider_present"])
        self.assertFalse(row["provider_machine_matches"])
        self.assertEqual(row["provider_machine"], 0x8664)
        self.assertEqual(row["missing"], ["RtlLengthSid", "#1516"])
        self.assertEqual(row["matched"], [])

    def test_export_comparison_distinguishes_missing_names_and_moved_ordinals(self):
        reference = {"exports": [{"name": "Same", "ordinal": 1}, {"name": "Moved", "ordinal": 2},
                                  {"name": "Missing", "ordinal": 3}, {"name": None, "ordinal": 4}]}
        project = {"exports": [{"name": "Same", "ordinal": 1}, {"name": "Moved", "ordinal": 3},
                                {"name": "NewName", "ordinal": 4}]}
        result = AUDIT.export_coverage(reference, project)
        self.assertEqual(result["matched_count"], 2)
        self.assertEqual(result["missing"], [{"name": "Missing", "ordinal": 3}])
        self.assertEqual(result["ordinal_mismatches"], [
            {"name": "Moved", "reference_ordinal": 2, "project_ordinal": 3}])
        self.assertEqual(AUDIT.export_coverage(reference, None)["missing_count"], 4)

    def test_selects_ultimate_x64_from_actual_xml_fields(self):
        xml = b'''<WIM><IMAGE INDEX="1"><NAME>Ultimate x86</NAME><WINDOWS><ARCH>0</ARCH><EDITIONID>Ultimate</EDITIONID></WINDOWS></IMAGE>
        <IMAGE INDEX="4"><NAME>Windows 7 ULTIMATE</NAME><WINDOWS><ARCH>9</ARCH><EDITIONID>Ultimate</EDITIONID>
        <VERSION><MAJOR>6</MAJOR><MINOR>1</MINOR><BUILD>7601</BUILD><SPBUILD>17514</SPBUILD></VERSION></WINDOWS></IMAGE></WIM>'''
        selection = AUDIT.select_ultimate(xml)
        self.assertEqual(selection["index"], 4)
        self.assertEqual(selection["version"]["build"], "7601")
        self.assertEqual(selection["edition"], "Ultimate")

    def test_rejects_missing_or_ambiguous_ultimate(self):
        with self.assertRaises(ValueError):
            AUDIT.select_ultimate(b"<WIM/>")
        image = b'<IMAGE INDEX="4"><WINDOWS><ARCH>9</ARCH><EDITIONID>Ultimate</EDITIONID></WINDOWS></IMAGE>'
        with self.assertRaises(ValueError):
            AUDIT.select_ultimate(b"<WIM>" + image + image + b"</WIM>")


if __name__ == "__main__":
    unittest.main()
