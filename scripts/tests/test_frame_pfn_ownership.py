"""Run both production physical allocators against the same physical bank."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class FramePfnOwnership(unittest.TestCase):
    def test_shared_bank(self):
        self.run_production("frame_pfn_ownership.rs")

    def test_kernel_alias_survives_user_mapping(self):
        self.run_production("pfn_kernel_alias.rs")

    def test_firmware_bank_selection(self):
        self.run_production("bootstrap_region.rs")

    def run_production(self, source):
        with tempfile.TemporaryDirectory(prefix="nt61-frame-pfn-") as directory:
            binary = pathlib.Path(directory) / "tests"
            compiled = subprocess.run(
                ["rustc", "--edition=2021", "--test", "-Awarnings",
                 str(ROOT / "scripts/tests" / source), "-o", str(binary)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            run = subprocess.run(
                [str(binary), "--test-threads=1"], capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
