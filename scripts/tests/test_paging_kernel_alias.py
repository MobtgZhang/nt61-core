"""Actual x64 page-table access and temporary mapping after user VA replacement."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class PagingKernelAlias(unittest.TestCase):
    def test_physical_tables(self):
        paging = (ROOT / "crates/arch/src/arch/x86_64/paging.rs").read_text()
        start = paging.index("unsafe fn read_table_entry(")
        end = paging.index("unsafe fn install_intermediate(", start)
        access = paging[start:end]
        start = paging.index("pub fn leaf_entry(")
        end = paging.index("pub unsafe fn load_page_root(", start)
        source = (ROOT / "scripts/tests/paging_kernel_alias.rs").read_text()
        source = source.replace("// PRODUCTION_ENTRY_ACCESS", access)
        source = source.replace("// PRODUCTION_LEAF_WALK", paging[start:end])
        source = source.replace("HYPERSPACE_PATH", str(ROOT / "crates/ntoskrnl/src/mm/hyperspace.rs"))
        with tempfile.TemporaryDirectory(prefix="nt61-paging-alias-") as directory:
            path = pathlib.Path(directory) / "tests.rs"
            path.write_text(source)
            binary = path.with_suffix("")
            built = subprocess.run(["rustc", "--edition=2021", "--test", str(path), "-o", str(binary)],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
