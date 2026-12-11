import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "check-native-ci-matrix.py"
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("native_ci_matrix", SCRIPT)
MATRIX = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MATRIX)


class NativeCiMatrix(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        verifier = patch.object(MATRIX.REPORTS, "verify_guest_provenance", return_value={"fixture": "verified"})
        self.addCleanup(verifier.stop)
        verifier.start()
        for index, architecture in enumerate(MATRIX.ARCHITECTURES):
            directory = self.directory(architecture)
            directory.mkdir()
            disk = f"{index:x}" * 64
            self.write(directory / "native-pe.json", {"architecture": architecture, "disk": {"sha256": disk}})
            checks = dict.fromkeys(sorted(MATRIX.REPORTS.required_guest_checks(architecture)), "passed")
            self.write(directory / "guest-checks.json", checks)
            self.write(directory / "build-inputs.json", {
                "schema_version": 1,
                "source": {"revision": "revision", "dirty": False, "worktree_sha256": "a" * 64},
                "sp1": {"reference": MATRIX.REPORTS.WIM_HASH},
                "desktop_icons": {}, "folder_picker_icons": {}, "tools": {"runner": index},
            })
            report = {
                "architecture": architecture,
                "source_revision": "revision",
                "source_dirty": False,
                "source_worktree_sha256": "a" * 64,
                "disk_sha256": disk,
                "native_archive_sha256": "c" * 64,
                "guest_checks": checks,
                "guest_execution": {"fixture": "verified"},
                "run_id": "10", "run_attempt": "2",
            }
            self.seal(directory, report)

    def directory(self, architecture):
        return self.root / f"nt61-native-{architecture}-2"

    def write(self, path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    def seal(self, directory, report):
        inputs = directory / "build-inputs.json"
        report["build_inputs_sha256"] = MATRIX.REPORTS.file_sha256(inputs)
        report["shared_inputs_sha256"] = MATRIX.REPORTS.input_identity(MATRIX.REPORTS.read_json(inputs))
        report["evidence_sha256"] = MATRIX.REPORTS.evidence_hashes(directory)
        self.write(directory / "validated.json", report)

    def validate(self):
        return MATRIX.validate(self.root, "revision", "10", "2")

    def test_accepts_complete_matching_matrix(self):
        manifest = self.validate()
        self.assertEqual(tuple(manifest["architectures"]), MATRIX.ARCHITECTURES)

    def test_rejects_incomplete_matrix(self):
        (self.directory("riscv64") / "validated.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.validate()

    def test_rejects_mixed_source_or_inputs(self):
        directory = self.directory("riscv64")
        report = MATRIX.REPORTS.read_json(directory / "validated.json")
        inputs_path = directory / "build-inputs.json"
        inputs = MATRIX.REPORTS.read_json(inputs_path)
        inputs["desktop_icons"] = {"outputs": ["unexpected"]}
        self.write(inputs_path, inputs)
        self.seal(directory, report)
        with self.assertRaisesRegex(ValueError, "identical source and SP1 inputs"):
            self.validate()

    def test_rejects_dirty_failed_or_wrong_revision_report(self):
        path = self.directory("x86_64") / "validated.json"
        original = MATRIX.REPORTS.read_json(path)
        for key, value, expected_error in (
            ("source_dirty", True, "clean checkout"),
            ("source_revision", "other", "workflow run"),
            ("run_attempt", "1", "another workflow run or attempt"),
        ):
            self.write(path, {**original, key: value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, expected_error):
                self.validate()

    def test_rejects_missing_check_even_when_summary_agrees(self):
        directory = self.directory("x86_64")
        report = MATRIX.REPORTS.read_json(directory / "validated.json")
        del report["guest_checks"]["native-vm"]
        self.write(directory / "guest-checks.json", report["guest_checks"])
        self.seal(directory, report)
        with self.assertRaisesRegex(ValueError, "failed, were skipped, or are missing"):
            self.validate()

    def test_rejects_downloaded_report_substitution(self):
        directory = self.directory("x86_64")
        self.write(directory / "native-pe.json", {})
        with self.assertRaisesRegex(ValueError, "downloaded evidence differs"):
            self.validate()


if __name__ == "__main__":
    unittest.main()
