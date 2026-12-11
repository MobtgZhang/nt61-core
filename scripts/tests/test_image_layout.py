"""Keep native and guest-runtime PE architecture checks distinct."""
import importlib.util
import pathlib
import struct
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("image_layout", ROOT / "scripts/test-image-layout.py")
layout = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(layout)


def pe(machine, subsystem=2):
    data = bytearray(256)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, machine)
    struct.pack_into("<H", data, 0x80 + 24 + 68, subsystem)
    return data


class ImageLayoutArchitecture(unittest.TestCase):
    def tree(self, root, machine):
        for name in layout.REQUIRED:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            subsystem = 3 if path.name in ("diskpart.exe", "bcdedit.exe") else 2
            path.write_bytes(pe(machine, subsystem))

    def test_native_and_compatibility_directories_across_all_host_architectures(self):
        for arch, machine in layout.MACHINES.items():
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                self.tree(root, machine)
                for directory, guest_machine in (("SysWOW64", 0x14c), ("SysX64", 0x8664)):
                    path = root / "Windows" / directory / "ntdll.dll"
                    path.parent.mkdir()
                    path.write_bytes(pe(guest_machine))
                result = layout.inspect(root, arch)
                self.assertTrue(result["passed"], result["errors"])
                (root / "Windows/System32/ntdll.dll").write_bytes(pe(0x14c))
                result = layout.inspect(root, arch)
                self.assertFalse(result["passed"])
                self.assertTrue(any("System32/ntdll.dll" in e for e in result["errors"]))

    def test_native_dll_is_rejected_in_wow64_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.tree(root, 0x8664)
            path = root / "Windows/SysWOW64/ntdll.dll"
            path.parent.mkdir()
            path.write_bytes(pe(0x8664))
            result = layout.inspect(root, "x86_64")
            self.assertFalse(result["passed"])
            self.assertTrue(any("expected 0x14c" in e for e in result["errors"]))


if __name__ == "__main__":
    unittest.main()
