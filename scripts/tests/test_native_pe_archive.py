import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile


SPEC = importlib.util.spec_from_file_location(
    "native_pe", Path(__file__).resolve().parents[1] / "verify-native-pe.py"
)
NATIVE_PE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE_PE)


def pe_header(machine, fill=0, dll=True, magic=0x20B, subsystem=3):
    image = bytearray(242)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 64)
    optional_size = 96 if magic == 0x10B else 112
    struct.pack_into("<4sHHIIIHHH", image, 64, b"PE\0\0", machine, 1, 0, 0, 0, optional_size,
                     0x2002 if dll else 2, magic)
    struct.pack_into("<H", image, 64 + 24 + 68, subsystem)
    image[-1] = fill
    return image


class NativePeArchive(unittest.TestCase):
    native_path = "system/Windows/System32/ntdll.dll"
    guest_path = "system/Windows/SysX64/ntdll.dll"

    def create_native_stage(self, stage, machine):
        system32 = stage / "system/Windows/System32"
        drivers = system32 / "drivers"
        drivers.mkdir(parents=True)
        (stage / "esp").mkdir()
        (stage / "esp/boot.efi").write_bytes(pe_header(machine, dll=False))
        for name in NATIVE_PE.REQUIRED:
            (system32 / name).write_bytes(pe_header(machine, dll=name.endswith((".dll", ".drv"))))
        driver = drivers / "native.sys"
        driver.write_bytes(pe_header(machine, dll=False))
        return system32, driver

    def create_paired_runtime(self, system32, amd64_dir):
        wow64 = system32.with_name("SysWOW64")
        amd64_dir.mkdir(exist_ok=True)
        wow64.mkdir(exist_ok=True)
        for name in ("rpcrt4.dll", "winmm.dll"):
            (amd64_dir / name).write_bytes(pe_header(0x8664))
            (wow64 / name).write_bytes(pe_header(0x014C, magic=0x10B))

    def test_amd64_images_require_both_bitnesses_of_rpc_and_winmm(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            system32, _ = self.create_native_stage(stage, 0x8664)
            self.create_paired_runtime(system32, system32)
            for dll_dir in (system32, system32.with_name("SysWOW64")):
                for dll in ("rpcrt4.dll", "winmm.dll"):
                    with self.subTest(directory=dll_dir.name, dll=dll):
                        path = dll_dir / dll
                        image = path.read_bytes()
                        path.unlink()
                        with self.assertRaisesRegex(ValueError, f"missing {dll_dir.name} runtime deliverables: {dll}"):
                            NATIVE_PE.audit(stage, "x86_64")
                        path.write_bytes(image)
            wow64_rpc = system32.with_name("SysWOW64") / "rpcrt4.dll"
            wow64_rpc.write_bytes(pe_header(0x8664))
            with self.assertRaisesRegex(ValueError, "SysWOW64/rpcrt4.dll: machine/magic"):
                NATIVE_PE.audit(stage, "x86_64")
            wow64_rpc.write_bytes(pe_header(0x014C, magic=0x10B))
            NATIVE_PE.audit(stage, "x86_64")

    def manifest(self, image, arch="aarch64"):
        return json.dumps({"architecture": arch, "files": [
            {"path": self.native_path, "namespace": "native", "sha256": hashlib.sha256(image).hexdigest()},
            {"path": self.guest_path, "namespace": "btl-x64"},
        ]})

    def test_package_contains_only_native_architecture(self):
        for arch, machine in NATIVE_PE.MACHINES.items():
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as directory:
                stage = Path(directory)
                native = stage / self.native_path
                native.parent.mkdir(parents=True)
                image = pe_header(machine)
                native.write_bytes(image)
                manifest = self.manifest(image, arch)
                path = stage / "native.zip"
                NATIVE_PE.write_archive(path, stage, manifest, json.loads(manifest)["files"])
                with zipfile.ZipFile(path) as archive:
                    self.assertEqual(set(archive.namelist()), {"pe-manifest.json", self.native_path})

    def test_rejects_wrong_architecture_even_with_matching_hash(self):
        foreign = pe_header(0x8664)
        self.assert_rejected(foreign, self.manifest(foreign), "target architecture")

    def test_rejects_changed_bytes_and_guest_members(self):
        image = pe_header(0xAA64)
        manifest = self.manifest(image)
        self.assert_rejected(pe_header(0xAA64, fill=1), manifest, "audited bytes")
        self.assert_rejected(image, manifest, "unexpected members", guest=True)

    def test_foreign_machine_is_only_allowed_for_explicit_guest_user_images(self):
        for arch, machine in NATIVE_PE.MACHINES.items():
            if arch == "x86_64":
                continue
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as directory:
                stage = Path(directory)
                system32, native_driver = self.create_native_stage(stage, machine)
                guest_enabled = arch != "mips64el"
                native_driver.write_bytes(pe_header(0x8664, dll=False))
                with self.assertRaisesRegex(ValueError, "native.sys: machine/magic"):
                    NATIVE_PE.audit(stage, arch, with_btl=guest_enabled)
                native_driver.write_bytes(pe_header(machine, dll=False))
                (system32 / "ntdll.dll").write_bytes(pe_header(0x8664))
                with self.assertRaisesRegex(ValueError, "System32/ntdll.dll: machine/magic"):
                    NATIVE_PE.audit(stage, arch, with_btl=guest_enabled)
                (system32 / "ntdll.dll").write_bytes(pe_header(machine))

                guest_dll = stage / self.guest_path
                guest_dll.parent.mkdir()
                guest_dll.write_bytes(pe_header(0x8664))
                with self.assertRaisesRegex(ValueError, "guest executable is excluded"):
                    NATIVE_PE.audit(stage, arch)
                if arch == "mips64el":
                    with self.assertRaisesRegex(ValueError, "does not package a BTL guest runtime"):
                        NATIVE_PE.audit(stage, arch, with_btl=True)
                    continue
                with self.assertRaisesRegex(ValueError, "missing SysX64 runtime deliverables"):
                    NATIVE_PE.audit(stage, arch, with_btl=True)
                self.create_paired_runtime(system32, guest_dll.parent)
                report = NATIVE_PE.audit(stage, arch, with_btl=True)
                guests = {entry["path"]: entry["machine"] for entry in report["files"]
                          if entry["namespace"] != "native"}
                self.assertEqual(guests, {self.guest_path: "0x8664", **{
                    f"system/Windows/{directory}/{name}": machine_code
                    for directory, machine_code in (("SysX64", "0x8664"), ("SysWOW64", "0x014c"))
                    for name in ("rpcrt4.dll", "winmm.dll")}})
                disguised = guest_dll.with_name("native.dll")
                disguised.write_bytes(pe_header(0x8664, subsystem=1))
                with self.assertRaisesRegex(ValueError, "native.dll:.*non-Win32 subsystem"):
                    NATIVE_PE.audit(stage, arch, with_btl=True)
                disguised.unlink()
                guest_dll.with_name("guest.sys").write_bytes(pe_header(0x8664, dll=False))
                with self.assertRaisesRegex(ValueError, "guest directory contains a driver"):
                    NATIVE_PE.audit(stage, arch, with_btl=True)

    def test_case_folded_directory_collision_fails_before_packaging(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            for path in ("esp", "system/Windows/System32", "system/windows/SysX64"):
                (stage / path).mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "case-insensitive staging path collision"):
                NATIVE_PE.audit(stage, "aarch64", with_btl=True)

    def assert_rejected(self, image, manifest, message, guest=False):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "native.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("pe-manifest.json", manifest)
                archive.writestr(self.native_path, image)
                if guest:
                    archive.writestr(self.guest_path, pe_header(0x8664))
            with self.assertRaisesRegex(ValueError, message):
                NATIVE_PE.audit_archive(path, manifest)


if __name__ == "__main__":
    unittest.main()
