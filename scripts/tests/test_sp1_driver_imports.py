import importlib.util
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location(
    "sp1_driver_imports", Path(__file__).resolve().parents[1] / "audit-sp1-driver-imports.py")
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class ImportResolution(unittest.TestCase):
    def test_binds_static_matches_to_disk_readback(self):
        report = {"providers": {"ntoskrnl.exe": {"machine": AUDIT.AMD64_PE, "sha256": "kernel"},
                                "wmilib.sys": None}}
        manifest = {"architecture": "x86_64", "disk": {"sha256": "a" * 64, "pe_count": 1}, "files": [
            {"path": "system/Windows/System32/ntoskrnl.exe", "namespace": "native", "machine": "0x8664",
             "sha256": "kernel"}]}
        AUDIT.bind_to_disk(report, manifest)
        self.assertEqual(report["disk_image_sha256"], "a" * 64)
        manifest["files"][0]["sha256"] = "other"
        with self.assertRaisesRegex(ValueError, "ntoskrnl.exe:.*differs from the audited disk"):
            AUDIT.bind_to_disk(report, manifest)

    def test_new_matches_do_not_mask_a_pinned_kernel_import_regression(self):
        reports = {driver: {"imports": [
            {"module": "ntoskrnl.exe", "symbol": symbol, "status": "matched"} for symbol in required
        ]} for driver, required in AUDIT.KERNEL_IMPORT_BASELINE.items()}
        self.assertEqual(AUDIT.check_baseline(reports), [])
        imports = reports["Classpnp.sys"]["imports"]
        next(row for row in imports if row["symbol"] == "RtlTimeToTimeFields")["status"] = "wrong_machine"
        imports.append({"module": "ntoskrnl.exe", "symbol": "KeSetEvent", "status": "matched"})
        self.assertEqual(AUDIT.check_baseline(reports), [
            {"driver": "Classpnp.sys", "module": "ntoskrnl.exe", "symbol": "RtlTimeToTimeFields", "status": "wrong_machine"},
        ])

    def test_resolves_export_by_name_and_forwarded_ordinal(self):
        providers = {
            "ntoskrnl.exe": {"machine": AUDIT.AMD64_PE, "exports": {"Routine": "HaL.dll.#48"}},
            "hal.dll": {"machine": AUDIT.AMD64_PE, "exports": {48: None}},
        }
        self.assertEqual(AUDIT.resolve(providers.get, "ntoskrnl.exe", "Routine"),
                         ("matched", [("ntoskrnl.exe", "Routine"), ("hal.dll", 48)]))
        self.assertEqual(AUDIT.resolve(providers.get, "hal.dll", "48")[0], "export_missing")

    def test_rejects_wrong_machine_and_missing_provider(self):
        providers = {"hal.dll": {"machine": (0x014c, 0x10b), "exports": {48: None}}}
        self.assertEqual(AUDIT.resolve(providers.get, "hal.dll", 48)[0], "wrong_machine")
        self.assertEqual(AUDIT.resolve(providers.get, "wmilib.sys", 1)[0], "module_missing")

    def test_rejects_cycles_and_invalid_forwarders(self):
        providers = {"hal.dll": {"machine": AUDIT.AMD64_PE, "exports": {
            48: "hal.#48", 49: "hal.#x", 50: "hal.#65536",
        }}}
        for ordinal, result in [(48, "forwarder_cycle_or_depth"), (49, "invalid_forwarder"),
                                (50, "invalid_forwarder")]:
            self.assertEqual(AUDIT.resolve(providers.get, "hal.dll", ordinal)[0], result)


if __name__ == "__main__":
    unittest.main()
