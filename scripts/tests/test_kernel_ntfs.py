"""Compile the kernel's actual disk-layout and mounted-index routines on the host.

Only the sector device is replaced. The legacy raw-device path deliberately
fails, matching boot after winload has supplied a system-volume RAM snapshot.
"""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class MountedNtfsChecks(unittest.TestCase):
    def test_kernel_layout_and_snapshot_index_reads(self):
        source = (ROOT / "crates/fs/src/fs/ntfs/mod.rs").read_text()
        boot_sector = re.search(r"(?ms)^pub struct NtfsBootSector \{.*?^}", source)[0]
        functions = "\n".join(re.search(r"(?ms)^fn " + name + r"\(.*?^}", source)[0]
                              for name in ("index_vcn_to_lcn", "read_index_bytes"))
        harness = r'''
extern crate alloc;
#[repr(C, packed)]
BOOT_SECTOR
struct NtfsData { cluster_size: u32, hidden_sectors: u64 }
struct NtfsFileSystem { ntfs_data: NtfsData }
fn read_sector(_: *mut (), _: u64, _: &mut [u8]) -> Result<(), ()> { Err(()) }
fn read_mounted_sector(_: &NtfsData, lba: u64, bytes: &mut [u8]) -> bool {
    if lba >= 64 { return false; }
    bytes.fill(lba as u8);
    true
}
FUNCTIONS
#[test]
fn index_stream_uses_mounted_volume_across_fragmented_runs() {
    let fs = NtfsFileSystem { ntfs_data: NtfsData { cluster_size: 4096, hidden_sectors: 2 } };
    // The read starts in the second sector of LCN 1 and crosses to LCN 4.
    let data = read_index_bytes(&fs, &[(1, 1), (4, 1)], 512, 4096).unwrap();
    for sector in 0..7 { assert_eq!(&data[sector*512..(sector+1)*512], &[11+sector as u8;512]); }
    assert_eq!(&data[3584..], &[34;512]);
    assert!(read_index_bytes(&fs, &[(1,1)],4096,1).is_none());
    assert!(read_index_bytes(&fs, &[(9,1)],0,512).is_none());
}
#[test]
fn bpb_fields_match_standard_ntfs_offsets() {
    use core::mem::{offset_of, size_of};
    assert_eq!(offset_of!(NtfsBootSector, media_descriptor),0x15);
    assert_eq!(offset_of!(NtfsBootSector, sectors_per_track),0x18);
    assert_eq!(offset_of!(NtfsBootSector, num_heads),0x1a);
    assert_eq!(offset_of!(NtfsBootSector, hidden_sectors),0x1c);
    assert_eq!(offset_of!(NtfsBootSector, total_sectors_32),0x20);
    assert_eq!(offset_of!(NtfsBootSector, drive_descriptor),0x24);
    assert_eq!(offset_of!(NtfsBootSector, total_sectors_64),0x28);
    assert_eq!(offset_of!(NtfsBootSector, mft_lcn),0x30);
    assert_eq!(offset_of!(NtfsBootSector, cluster_per_index_record),0x44);
    assert_eq!(size_of::<NtfsBootSector>(),0x54);
}
'''.replace("BOOT_SECTOR", boot_sector).replace("FUNCTIONS", functions)
        with tempfile.TemporaryDirectory(prefix="nt61-ntfs-test-") as directory:
            src = pathlib.Path(directory) / "mounted.rs"
            binary = pathlib.Path(directory) / "mounted"
            src.write_text(harness)
            built = subprocess.run(["rustc", "--edition=2021", "--test", str(src), "-o", str(binary)],
                                   text=True, capture_output=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], text=True, capture_output=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
