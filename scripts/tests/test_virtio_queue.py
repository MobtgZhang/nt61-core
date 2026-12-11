"""Production VirtIO ring mapping lifetime and GPU protocol regressions."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class VirtioQueueChecks(unittest.TestCase):
    def run_rust(self, source):
        with tempfile.TemporaryDirectory(prefix="nt61-virtqueue-") as directory:
            binary = pathlib.Path(directory) / "tests"
            built = subprocess.run(
                ["rustc", "--edition=2021", "--test",
                 str(ROOT / "scripts/tests" / source), "-o", str(binary)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)

    def test_mapping_lifetime(self):
        self.run_rust("virtio_queue_alias.rs")

    def test_gpu_protocol(self):
        self.run_rust("virtio_gpu.rs")


if __name__ == "__main__":
    unittest.main()
