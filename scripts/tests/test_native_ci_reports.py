import importlib.util
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from test_native_pe_archive import NATIVE_PE, pe_header


SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("ci_reports", SCRIPTS / "check-native-ci-reports.py")
CI_REPORTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CI_REPORTS)


class BuildInputReports(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.source = {"revision": "candidate", "dirty": False, "worktree_sha256": "source"}
        icon = self.root / "crates/desktop/src/applications/sample/resources/icon.ico"
        raster = icon.with_name("icon-16.rgba")
        picker = self.root / "crates/desktop/assets/folder-picker/folder.png"
        self.inputs = {"schema_version": 1, "source": dict(self.source),
                       "sp1": {"reference": {"version": "6.1.7601.17514", "architecture": "amd64",
                               "index": 4, "sku": "Ultimate", "language": "zh-CN",
                               "sha256": CI_REPORTS.WIM_HASH}}}
        groups = {
            ("source", "inputs"): [self.root / path for path in ("Cargo.lock", "rust-toolchain.toml")],
            ("sp1", "inputs"): [self.root / path for path in CI_REPORTS.SP1_INPUTS],
            ("sp1", "outputs"): [self.root / path for path in CI_REPORTS.SP1_OUTPUTS],
            ("desktop_icons", "inputs"): [self.root / "scripts/generate-application-icons.py", icon],
            ("desktop_icons", "outputs"): [raster],
            ("folder_picker_icons", "inputs"): [picker],
        }
        for (group, kind), paths in groups.items():
            records = []
            for path in paths:
                path.parent.mkdir(parents=True, exist_ok=True)
                data = bytes(16 * 16 * 4) if path == raster else b"fixture"
                path.write_bytes(data)
                records.append({"path": path.relative_to(self.root).as_posix(), "bytes": len(data),
                                "sha256": hashlib.sha256(data).hexdigest()})
            self.inputs.setdefault(group, {})[kind] = records
        for name, value in (("worktree_source", self.source),
                            ("desktop_icon_paths", [(icon, [(raster, 16)])]),
                            ("folder_picker_paths", [picker])):
            replacement = patch.object(CI_REPORTS, name, return_value=value)
            replacement.start()
            self.addCleanup(replacement.stop)

    def test_accepts_complete_inputs(self):
        self.assertEqual(CI_REPORTS.verify_build_inputs(self.root, self.inputs), self.inputs["source"])

    def test_requires_every_manifest_record(self):
        for group, kind in (("source", "inputs"), ("sp1", "inputs"), ("sp1", "outputs"),
                            ("desktop_icons", "inputs"), ("desktop_icons", "outputs"),
                            ("folder_picker_icons", "inputs")):
            with self.subTest(group=group, kind=kind):
                records = self.inputs[group][kind]
                omitted = records.pop()
                try:
                    with self.assertRaisesRegex(ValueError, "Incomplete"):
                        CI_REPORTS.verify_build_inputs(self.root, self.inputs)
                finally:
                    records.append(omitted)

    def test_rejects_duplicate_and_unexpected_records(self):
        records = self.inputs["folder_picker_icons"]["inputs"]
        for path in (records[0]["path"], "../outside.png", "/outside.png"):
            with self.subTest(path=path):
                records.append({**records[0], "path": path})
                try:
                    with self.assertRaisesRegex(ValueError, "Incomplete"):
                        CI_REPORTS.verify_build_inputs(self.root, self.inputs)
                finally:
                    records.pop()

    def test_rejects_changed_size_and_digest(self):
        record = self.inputs["folder_picker_icons"]["inputs"][0]
        path = self.root / record["path"]
        for data in (b"changed", b"longer fixture"):
            with self.subTest(data=data):
                path.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "Build input changed"):
                    CI_REPORTS.verify_build_inputs(self.root, self.inputs)

    def test_requires_explicit_dirty_opt_in(self):
        self.source["dirty"] = True
        self.inputs["source"]["dirty"] = True
        with self.assertRaisesRegex(ValueError, "clean Git worktree"):
            CI_REPORTS.verify_build_inputs(self.root, self.inputs)
        self.assertEqual(
            CI_REPORTS.verify_build_inputs(self.root, self.inputs, allow_dirty=True), self.inputs["source"]
        )

    def test_rejects_changed_source(self):
        self.inputs["source"]["worktree_sha256"] = "previous"
        with self.assertRaisesRegex(ValueError, "worktree changed"):
            CI_REPORTS.verify_build_inputs(self.root, self.inputs)


class NativeCiReports(unittest.TestCase):
    arch = "aarch64"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.reports = Path(directory.name)
        self.write("native-pe.json", {"architecture": self.arch, "disk": {"sha256": "disk"},
                   "native_counts": {"exe": 1, "dll": 2, "sys": 1},
                   "files": [{"path": f"system/Windows/System32/{name}", "sha256": digest}
                             for name, digest in (("ntoskrnl.exe", "kernel"),
                                                  ("ntdll.dll", "ntdll"), ("kernel32.dll", "kernel32"))]})
        self.boot = {"architecture": self.arch, "cpus": 4, "passed": True, "disk_image_sha256": "disk", "gpu": "ramfb"}
        self.write(f"smp/{self.arch}/result.json", self.boot)
        self.write(f"smp/{self.arch}/smp-result.json", {"architecture": self.arch, "passed": True, "requested": 4})
        self.fixture = {"architecture": self.arch, "cpus": 4, "passed": True, "staged_kernel_sha256": "kernel",
                        "staged_kernel32_sha256": "kernel32", "source_ntdll_sha256": "ntdll"}
        thread_dir = self.reports / "native-thread"
        thread_dir.mkdir()
        image = thread_dir / "logonui.exe"
        image.write_bytes(pe_header(NATIVE_PE.MACHINES[self.arch], dll=False))
        scripts = Path(CI_REPORTS.__file__).parent
        sources = scripts / "fixtures" / "native-services"
        self.thread = {**self.fixture, "checks": list(CI_REPORTS.THREAD_CHECKS), "execution": "native-ring3-syscall"}
        for field, source in (("runner_sha256", scripts / "test-native-sync.py"),
                              ("fixture_source_sha256", sources / "thread_boundary.c"),
                              ("fixture_thunk_sha256", sources / f"{self.arch}.S"),
                              ("fixture_sha256", image)):
            self.thread[field] = hashlib.sha256(source.read_bytes()).hexdigest()
        self.write("native-thread/result.json", self.thread)
        self.tls_log = thread_dir / "serial.log"
        self.tls_log.write_text("".join(f"[NATIVE-TLS] {index:02x} {0:016x} {0:08x}\n"
                                        for index, _ in enumerate(CI_REPORTS.TLS_CASES))
                                + "[NATIVE-THREAD] PASS\nK:exit-code=0x000000000061E117\n"
                                "PS: process exit pid=0x0000000000000100\n")
        self.imports = {}
        for mode in CI_REPORTS.FIXTURES:
            directory = self.reports / "native-imports" / mode
            directory.mkdir(parents=True)
            (directory / "logonui.exe").write_bytes(image.read_bytes())
            report = {**self.fixture, **{field: self.thread[field] for field in
                      ("runner_sha256", "fixture_thunk_sha256", "fixture_sha256")},
                      "fixture_source_sha256": hashlib.sha256((sources / "imports.c").read_bytes()).hexdigest(),
                      "staged_ntdll_sha256": "ntdll" if mode in ("valid", "missing") else "changed"}
            if mode == "valid":
                report.update(execution="native-ring3-syscall", checks=list(CI_REPORTS.IMPORT_CHECKS))
            elif mode in CI_REPORTS.FOREIGN_MACHINES:
                report.update(execution="staging-machine-rejection", staging_diagnostic=
                              f"ntdll.dll: expected PE machine/magic, found {CI_REPORTS.FOREIGN_MACHINES[mode]}")
            else:
                report.update(execution="bootstrap-load-rejection", loader_diagnostic=CI_REPORTS.IMPORT_REJECTIONS[mode][0])
            self.imports[mode] = report
            self.write(f"native-imports/{mode}/result.json", report)

    def write(self, name, report):
        path = self.reports / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report), encoding="utf-8")

    def test_accepts_bound_reports(self):
        result = CI_REPORTS.verify(self.reports, self.arch)
        self.assertEqual(result["boot_cpus"], 4)
        self.assertEqual(result["desktop_backend"], "ramfb")
        self.assertEqual(result["native_import_fixtures"], list(CI_REPORTS.FIXTURES))

    def test_mips64el_requires_both_checks_against_the_audited_disk(self):
        arch = "mips64el"
        self.write("native-pe.json", {"architecture": arch, "disk": {"sha256": "disk"}, "native_counts": {}})
        desktop = {"architecture": arch, "cpus": 4, "format": "ntfs", "passed": True, "disk_image_sha256": "disk"}
        imports = {"architecture": arch, "cpus": 4, "passed": True,
                   "audited_disk_sha256": "disk", "boot_disk_sha256": "fixture",
                   "imports": ["ntdll.dll!#223"]}
        self.write("mips64el-desktop/result.json", desktop)
        self.write("mips64el-imports/result.json", imports)
        self.assertEqual(CI_REPORTS.verify(self.reports, arch)["native_imports"], imports["imports"])
        self.write("mips64el-imports/result.json", {**imports, "boot_disk_sha256": "disk"})
        with self.assertRaisesRegex(ValueError, "native imports did not pass"):
            CI_REPORTS.verify(self.reports, arch)
        self.write("mips64el-desktop/result.json", {**desktop, "disk_image_sha256": "old"})
        with self.assertRaisesRegex(ValueError, "desktop did not pass"):
            CI_REPORTS.verify(self.reports, arch)

    def test_final_archive_matches_the_published_manifest(self):
        member = "system/Windows/System32/kernel32.dll"
        image = pe_header(NATIVE_PE.MACHINES[self.arch])
        artifact = self.reports / f"nt61-native-{self.arch}.zip"
        self.write("native-pe.json", {"architecture": self.arch, "files": [
            {"path": member, "namespace": "native", "sha256": hashlib.sha256(image).hexdigest()}]})
        manifest = (self.reports / "native-pe.json").read_bytes()
        with zipfile.ZipFile(artifact, "w") as archive:
            archive.writestr("pe-manifest.json", manifest)
            archive.writestr(member, image)
        self.assertEqual(CI_REPORTS.verify_archive(self.reports, self.arch),
                         hashlib.sha256(artifact.read_bytes()).hexdigest())
        with zipfile.ZipFile(artifact, "w") as archive:
            archive.writestr("pe-manifest.json", manifest)
            archive.writestr(member, pe_header(0x8664))
        with self.assertRaisesRegex(ValueError, "target architecture"):
            CI_REPORTS.verify_archive(self.reports, self.arch)

    def test_rejects_old_boot_report(self):
        self.write(f"smp/{self.arch}/result.json", {**self.boot, "disk_image_sha256": "old"})
        with self.assertRaisesRegex(ValueError, "audited disk"):
            CI_REPORTS.verify(self.reports, self.arch)

    def test_rejects_fixture_from_wrong_dll(self):
        self.write("native-imports/tls/result.json", {**self.fixture, "source_ntdll_sha256": "old",
                   "staged_ntdll_sha256": "changed"})
        with self.assertRaisesRegex(ValueError, "did not originate"):
            CI_REPORTS.verify(self.reports, self.arch)

    def test_rejects_missing_fixture_mutation(self):
        self.write("native-imports/tls/result.json", {**self.fixture, "staged_ntdll_sha256": "ntdll"})
        with self.assertRaisesRegex(ValueError, "did not stage"):
            CI_REPORTS.verify(self.reports, self.arch)

    def test_rejects_incomplete_import_execution(self):
        self.write("native-imports/valid/result.json", {**self.imports["valid"], "checks": []})
        with self.assertRaisesRegex(ValueError, "import checks are incomplete"):
            CI_REPORTS.verify(self.reports, self.arch)

    def test_rejects_wrong_rejection_layer(self):
        self.write("native-imports/tls/result.json", {**self.imports["tls"], "execution": "staging-machine-rejection"})
        with self.assertRaisesRegex(ValueError, "bootstrap loader rejection"):
            CI_REPORTS.verify(self.reports, self.arch)

    def test_rejects_incomplete_thread_checks(self):
        self.write("native-thread/result.json", {**self.thread, "checks": [CI_REPORTS.THREAD_CHECKS[0]]})
        with self.assertRaisesRegex(ValueError, "thread boundary checks did not pass"):
            CI_REPORTS.verify(self.reports, self.arch)

    def test_rejects_thread_check_with_unaudited_kernel32(self):
        self.write("native-thread/result.json", {**self.thread, "staged_kernel32_sha256": "old"})
        with self.assertRaisesRegex(ValueError, "thread boundary checks did not pass"):
            CI_REPORTS.verify(self.reports, self.arch)

    def test_rejects_wrong_thread_fixture_image(self):
        (self.reports / "native-thread/logonui.exe").write_bytes(b"different fixture")
        with self.assertRaisesRegex(ValueError, "does not match logonui.exe"):
            CI_REPORTS.verify(self.reports, self.arch)

    def test_rejects_foreign_machine_even_with_matching_thread_fixture_digest(self):
        image = pe_header(NATIVE_PE.MACHINES["x86_64"], dll=False)
        (self.reports / "native-thread/logonui.exe").write_bytes(image)
        self.write("native-thread/result.json", {**self.thread,
                   "fixture_sha256": hashlib.sha256(image).hexdigest()})
        with self.assertRaisesRegex(ValueError, "not a native aarch64 PE32\\+ executable"):
            CI_REPORTS.verify(self.reports, self.arch)

    def test_original_notepad_requires_both_bitnesses_and_the_audited_disk(self):
        programs = [dict.fromkeys(CI_REPORTS.NOTEPAD_CHECKS, True)
                    | {"image": name, "sha256": digest, "zh_cn_mui_sha256": mui_digest}
                    for name, (digest, mui_digest) in CI_REPORTS.NOTEPAD_IMAGES.items()]
        boot = {"boot_chain_verified": True, "source_sha256": "base", "base_sha256": "base",
                "boot_disk_sha256": "disposable"}
        report = {"architecture": "x86_64", "passed": True, "disk_image_sha256": "disposable",
                  "interaction": {"original_programs": programs, "boot_image": boot, "passed": True}}
        self.assertEqual(CI_REPORTS.verify_original_notepad(report, "base"), list(CI_REPORTS.NOTEPAD_IMAGES))
        with self.assertRaisesRegex(ValueError, "audited disk"):
            CI_REPORTS.verify_original_notepad(report, "different")
        programs[1]["exit_status_zero"] = False
        with self.assertRaisesRegex(ValueError, "interactive lifecycle"):
            CI_REPORTS.verify_original_notepad(report, "base")
        programs.pop()
        with self.assertRaisesRegex(ValueError, "both SP1 binaries"):
            CI_REPORTS.verify_original_notepad(report, "base")

    def test_win7_requires_every_probe_and_case(self):
        reference = CI_REPORTS.WIN7_REFERENCE["sha256"]["ntoskrnl.exe"]
        behavior = {probe: {"candidate_sha256": "kernel", "reference_sha256": reference,
                            "mismatches": [], "cases": count}
                    for probe, count in CI_REPORTS.WIN7_CASES.items()}
        self.assertEqual(CI_REPORTS.verify_win7_behavior(behavior, "kernel"), 4431)
        probe = next(iter(behavior))
        with self.assertRaisesRegex(ValueError, "is incomplete"):
            CI_REPORTS.verify_win7_behavior({probe: behavior[probe]}, "kernel")
        wrong_reference = {**behavior, probe: {**behavior[probe], "reference_sha256": "different"}}
        with self.assertRaisesRegex(ValueError, "is incomplete"):
            CI_REPORTS.verify_win7_behavior(wrong_reference, "kernel")
        behavior[probe]["cases"] -= 1
        with self.assertRaisesRegex(ValueError, "is incomplete"):
            CI_REPORTS.verify_win7_behavior(behavior, "kernel")

    def test_amd64_vm_checks_require_audited_kernel_and_ring3_evidence(self):
        arch = "x86_64"
        directory = self.reports / "native-vm"
        directory.mkdir()
        image = pe_header(NATIVE_PE.MACHINES[arch], dll=False)
        (directory / "logonui.exe").write_bytes(image)
        sources = SCRIPTS / "fixtures" / "native-services"
        checks = ["instruction validation", "instruction execution", "virtual memory capture"]
        report = {**self.fixture, "architecture": arch, "execution": "native-ring3-syscall",
                  "vm_only": True, "sync_only": False, "checks": checks,
                  "runner_sha256": self.thread["runner_sha256"],
                  "fixture_sha256": hashlib.sha256(image).hexdigest(),
                  "fixture_source_sha256": hashlib.sha256((sources / "services.c").read_bytes()).hexdigest(),
                  "fixture_thunk_sha256": hashlib.sha256((sources / "x86_64.S").read_bytes()).hexdigest()}
        self.write("native-vm/result.json", report)
        serial = directory / "serial.log"
        lines = ["[LOGONUI] enter ring3", *(f"[NATIVE-SERVICES] {check} passed" for check in checks),
                 "[NATIVE-SERVICES] PASS"]
        serial.write_text("\n".join(lines))
        self.assertEqual(CI_REPORTS.verify_native_vm(self.reports, arch, "kernel"), checks)
        with self.assertRaisesRegex(ValueError, "audited kernel"):
            CI_REPORTS.verify_native_vm(self.reports, arch, "wrong kernel")
        serial.write_text("\n".join(lines[1:]))
        with self.assertRaisesRegex(ValueError, "Ring 3 evidence"):
            CI_REPORTS.verify_native_vm(self.reports, arch, "kernel")

    def test_win7_tls_must_match_native_fixture_and_raw_observations(self):
        observed = CI_REPORTS.guest_observations(self.tls_log)
        report = {"reference": CI_REPORTS.WIN7_REFERENCE["reference"], "method": CI_REPORTS.REFERENCE_METHOD,
                  "sha256": CI_REPORTS.reference_hashes(CI_REPORTS.WIN7_REFERENCE),
                  "candidate_fixture_sha256": self.thread["fixture_sha256"],
                  "cases": [{"operation": operation, "slot": slot, "reference": value, "candidate": value}
                            for (operation, slot), value in zip(CI_REPORTS.TLS_CASES, observed)]}
        self.assertEqual(CI_REPORTS.verify_win7_tls(report, observed, self.thread["fixture_sha256"]), 12)
        with self.assertRaisesRegex(ValueError, "reference or guest fixture"):
            CI_REPORTS.verify_win7_tls(report, observed, "wrong fixture")
        report["cases"][0]["candidate"] = [1, 0]
        with self.assertRaisesRegex(ValueError, "differs from the guest log"):
            CI_REPORTS.verify_win7_tls(report, observed, self.thread["fixture_sha256"])

    def test_tls_log_rejects_repeated_or_missing_observations(self):
        lines = self.tls_log.read_text().splitlines(keepends=True)
        self.tls_log.write_text("".join(lines[1:]))
        with self.assertRaisesRegex(ValueError, "missing"):
            CI_REPORTS.guest_observations(self.tls_log)
        self.tls_log.write_text("".join(lines[:1] + lines))
        with self.assertRaisesRegex(ValueError, "repeated"):
            CI_REPORTS.guest_observations(self.tls_log)


if __name__ == "__main__":
    unittest.main()
