"""Check Make's architecture boundary without compiling or launching QEMU."""

import pathlib
import subprocess
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]


class MakeArchitectureChecks(unittest.TestCase):
    def make(self, value):
        return subprocess.run(
            ["make", "--no-print-directory", "-n", "run", f"ARCH={value}"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )

    def test_supported_architectures_reach_matching_build_and_emulator(self):
        for arch in ("x86_64", "aarch64", "riscv64", "loongarch64"):
            with self.subTest(arch=arch):
                result = self.make(arch)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"--arch {arch}", result.stdout)
                self.assertIn(f"qemu-system-{arch} ", result.stdout)

    def test_positional_architecture_selects_matching_build_and_emulator(self):
        for action in ("run", "run-serial", "run-gtk"):
            for arch in ("x86_64", "aarch64", "riscv64", "loongarch64"):
                with self.subTest(action=action, arch=arch):
                    result = subprocess.run(
                        ["make", "--no-print-directory", "-n", action, arch],
                        cwd=ROOT, text=True, capture_output=True, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"--arch {arch}", result.stdout)
                    self.assertIn(f"qemu-system-{arch} ", result.stdout)
                    if arch != "x86_64":
                        self.assertNotIn("qemu-system-x86_64 ", result.stdout)

    def test_ambiguous_architectures_fail_before_building(self):
        for arguments in (("run", "riscv64", "loongarch64"),
                          ("run", "riscv64", "ARCH=loongarch64")):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    ["make", "--no-print-directory", "-n", *arguments],
                    cwd=ROOT, text=True, capture_output=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Conflicting architectures", result.stderr)
                self.assertNotIn("cargo", result.stdout)

    def test_malformed_architectures_fail_before_recursive_make_or_cargo(self):
        for arch in ("=riscv64", "=loongarch64", "risc64", "", "riscv64 x86_64"):
            with self.subTest(arch=arch):
                result = self.make(arch)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Invalid ARCH", result.stderr)
                self.assertNotIn("cargo", result.stdout)
                self.assertNotIn("make run-", result.stdout)

    def test_display_modes_select_one_gpu_on_every_architecture(self):
        for arch in ("x86_64", "aarch64", "riscv64", "loongarch64"):
            for mode, device in (("safe", "virtio-gpu-pci"), ("ramfb", "ramfb"),
                                 ("gl", "virtio-gpu-gl-pci")):
                with self.subTest(arch=arch, mode=mode):
                    result = subprocess.run(
                        ["make", "--no-print-directory", "-n", "run", f"ARCH={arch}",
                         f"QEMU_GPU_MODE={mode}"], cwd=ROOT, text=True,
                        capture_output=True, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    launch = next(line for line in result.stdout.splitlines()
                                  if f"qemu-system-{arch} -machine" in line)
                    self.assertEqual(launch.count(f"-device {device}"), 1)
                    self.assertIn("-device virtio-tablet-pci", launch)
                    if mode == "gl":
                        self.assertIn("-display gtk,gl=on", launch)

    def test_unknown_display_mode_is_rejected(self):
        result = subprocess.run(
            ["make", "-n", "run", "QEMU_GPU_MODE=typo"], cwd=ROOT,
            text=True, capture_output=True, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid QEMU_GPU_MODE", result.stderr)

    def test_img_alias_launches_ram_backed_raw_volume_on_every_architecture(self):
        for arch in ("x86_64", "aarch64", "riscv64", "loongarch64"):
            with self.subTest(arch=arch):
                result = subprocess.run(
                    ["make", "--no-print-directory", "-n", "run", f"ARCH={arch}", "FORMAT=img"],
                    cwd=ROOT, text=True, capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--format-flag ramfs", result.stdout)
                self.assertIn(f"build/{arch}/ramfs/images/disk.img", result.stdout)

    def test_iso_optical_device_precedes_saved_firmware_shell(self):
        for arch in ("x86_64", "aarch64", "riscv64", "loongarch64"):
            with self.subTest(arch=arch):
                result = subprocess.run(
                    ["make", "--no-print-directory", "-n", "run", f"ARCH={arch}", "FORMAT=iso"],
                    cwd=ROOT, text=True, capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("scsi-cd,drive=cd0,bus=scsi0.0,bootindex=1", result.stdout)


if __name__ == "__main__":
    unittest.main()
