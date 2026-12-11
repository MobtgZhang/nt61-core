"""Exercise the kernel's real EXT directory/inode readers against standard volumes."""
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = ROOT / "crates/fs/src/fs/ext2"


class KernelExtChecks(unittest.TestCase):
    def test_directory_and_extent_readers(self):
        with tempfile.TemporaryDirectory(prefix="nt61-ext-test-") as temporary:
            directory = pathlib.Path(temporary)
            superblock = (SOURCE / "superblock.rs").read_text().split(
                "// Superblock read Functions")[0]
            (directory / "superblock.rs").write_text(superblock + r'''
pub unsafe fn read_sector(device: *mut (), sector: u64, buffer: &mut [u8]) -> Result<(), i32> {
    let disk = &*(device as *const Vec<u8>);
    let start = (sector as usize).checked_mul(512).ok_or(-1)?;
    let bytes = disk.get(start..start.checked_add(buffer.len()).ok_or(-1)?).ok_or(-1)?;
    buffer.copy_from_slice(bytes);
    Ok(())
}
pub unsafe fn read_sectors(device: *mut (), start: u64, _: u32, buffer: &mut [u8]) -> Result<(), i32> {
    read_sector(device, start, buffer)
}
pub fn write_sector(_: *mut (), _: u64, _: &[u8]) -> Result<(), i32> { Err(-1) }
''')
            (directory / "dir.rs").write_text((SOURCE / "dir.rs").read_text() + r'''
#[test]
fn standard_directory_records_and_corruption() {
    for filetype in [true, false] {
        // A standard on-disk record, independent of the kernel's encoder.
        let mut bytes = vec![0u8; 24];
        bytes[0..4].copy_from_slice(&42u32.to_le_bytes());
        bytes[4..6].copy_from_slice(&24u16.to_le_bytes());
        bytes[6] = 12;
        bytes[7] = if filetype { EXT2_FT_REG_FILE } else { 0 };
        bytes[8..20].copy_from_slice(b"explorer.exe");
        let mut entries = Vec::new();
        unsafe { parse_directory_entries(&bytes, filetype, &mut entries) };
        assert_eq!(entries.len(), 1, "FILETYPE={filetype}");
        assert_eq!(entries[0].name, "explorer.exe");
        let entry = unsafe { find_entry_in_buffer(&bytes, b"explorer.exe", filetype) }.unwrap();
        assert_eq!(entry.get_name(), b"explorer.exe");
        assert!(unsafe { find_entry_in_buffer(&bytes, b"EXPLORER.EXE", filetype) }.is_some());
        assert_eq!(create_dir_entry(42, b"explorer.exe", EXT2_FT_REG_FILE, filetype).len(), 20);
        for malformed in [vec![0; 8], vec![0; 7], vec![0xff; 32]] {
            assert!(unsafe { find_entry_in_buffer(&malformed, b"test", filetype) }.is_none());
        }
    }
}
''')
            for name in ("inode", "extent", "group"):
                shutil.copyfile(SOURCE / f"{name}.rs", directory / f"{name}.rs")
            harness = r'''
#![allow(dead_code, unused_imports)]
extern crate alloc;
mod libs { pub mod ntdll {
    pub mod status { pub const STATUS_UNSUCCESSFUL: i32 = -1; }
    pub mod types { pub type NTSTATUS = i32; }
} }
mod fs { pub type FsResult<T> = Result<T, FsError>; pub enum FsError {} }
mod superblock;
mod inode;
mod extent;
mod group;
mod dir;
#[test]
fn inline_extents_and_indirect_nodes() {
    let mut sb: superblock::Ext2SuperBlock = unsafe { core::mem::zeroed() };
    assert_eq!(core::mem::size_of::<superblock::Ext2SuperBlock>(), 1024);
    sb.block_size = 2; // 4096
    sb.incompatible_features = 0x40;
    let mut inode: inode::Ext2Inode = unsafe { core::mem::zeroed() };
    inode.flags = inode::EXT2_EXTENTS_FL;
    inode.block[..6].copy_from_slice(&[0x0001f30a, 4, 0, 0, 24, 10]);
    let mut disk = vec![0u8; 4096 * 64];
    let device = &mut disk as *mut Vec<u8> as *mut ();
    assert_eq!(unsafe { inode::logical_to_lba(device, &sb, &inode, 23) }, Some(33 * 8));
    assert!(unsafe { inode::logical_to_lba(device, &sb, &inode, 24) }.is_none());
    // Two child nodes: select the last index with key <= requested block.
    inode.block[..9].copy_from_slice(&[0x0002f30a, 0x00010004, 0, 0, 3, 0, 20, 4, 0]);
    for (block, logical, physical) in [(3usize, 0u32, 10u32), (4, 20, 30)] {
        let node = &mut disk[block*4096..(block+1)*4096];
        node[..4].copy_from_slice(&0x0001f30au32.to_le_bytes());
        node[4..6].copy_from_slice(&340u16.to_le_bytes());
        node[12..16].copy_from_slice(&logical.to_le_bytes());
        node[16..18].copy_from_slice(&20u16.to_le_bytes());
        node[20..24].copy_from_slice(&physical.to_le_bytes());
    }
    assert_eq!(unsafe { inode::logical_to_lba(device, &sb, &inode, 25) }, Some(35 * 8));
    // Extent support in the superblock does not turn traditional inodes into extents.
    inode.flags = 0;
    inode.block[0] = 50;
    assert_eq!(unsafe { inode::logical_to_lba(device, &sb, &inode, 0) }, Some(50 * 8));
}
#[test]
fn standard_volume_system_process_path_and_full_content() {
    let Ok(path) = std::env::var("NT61_EXT_TEST_IMAGE") else { return; };
    let mut disk = std::fs::read(path).unwrap();
    let sb = unsafe { core::ptr::read_unaligned(disk[1024..].as_ptr() as *const superblock::Ext2SuperBlock) };
    let device = &mut disk as *mut Vec<u8> as *mut ();
    let ino = unsafe { dir::path_lookup(device, &sb, b"/Windows/System32/winlogon.exe") }.unwrap();
    let inode = unsafe { inode::read_inode(device, &sb, ino) }.unwrap();
    let mut content = vec![0; 100_000];
    assert_eq!(unsafe { inode::read_file_data(device, &sb, &inode, 0, &mut content) }, content.len());
    assert!(content.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
}
'''
            src = directory / "test.rs"
            binary = directory / "test"
            src.write_text(harness)
            built = subprocess.run(["rustc", "--edition=2021", "--test", str(src), "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            if shutil.which("mke2fs"):
                stage = directory / "stage/Windows/System32"
                stage.mkdir(parents=True)
                (stage / "winlogon.exe").write_bytes(bytes(i % 251 for i in range(100_000)))
                for kind, features in (("ext2", "^64bit,^metadata_csum"), ("ext4", "^64bit,^metadata_csum"), ("ext4", "64bit,^metadata_csum")):
                    image = directory / "volume.img"
                    image.write_bytes(b"")
                    subprocess.run(["mke2fs", "-q", "-F", "-t", kind, "-b", "4096", "-I", "256", "-O", features, "-d", str(directory / "stage"), str(image), "4096"], check=True, capture_output=True)
                    import os
                    ran = subprocess.run([str(binary)], env={**os.environ, "NT61_EXT_TEST_IMAGE": str(image)}, capture_output=True, text=True, timeout=10)
                    self.assertEqual(ran.returncode, 0, kind + ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
