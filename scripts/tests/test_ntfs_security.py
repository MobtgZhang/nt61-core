"""Exercise production NTFS security persistence on disposable mkntfs volumes."""

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
NTFS = ROOT / "crates/fs/src/fs/ntfs"


def production_functions(file, *names):
    source = (NTFS / file).read_text()
    return "\n".join(re.search(rf"(?ms)^(?:pub(?:\((?:super|crate)\))? )?fn {name}\(.*?^}}", source)[0] for name in names)


HARNESS = r'''
#![allow(dead_code)]
extern crate alloc;
use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Mutex;
use ntfs::MftStream;
struct Lock<T>(Mutex<T>);
impl<T> Lock<T> { fn lock(&self) -> std::sync::MutexGuard<'_, T> { self.0.lock().unwrap() } }

type NTSTATUS = u32;
const STATUS_UNSUCCESSFUL: u32 = 0xc0000001;
const STATUS_MEDIA_WRITE_PROTECTED: u32 = 0xc00000a2;
mod system_records { pub const SECURE: u64 = 9; pub const FIRST_USER_RECORD: u64 = 32; }
mod fs { pub mod ntfs { pub use crate::NtfsData; } }
mod hal { pub mod serial { pub fn write_string(_: &str) {} } }
#[macro_export] macro_rules! boot_debug_println { ($($arg:tt)*) => {} }

pub struct NtfsData {
    file: RefCell<File>, cluster_size: u32, hidden_sectors: u64, mft_start: u64,
    mft_record_size: u32, volume_serial: u64, writable: bool, writes: RefCell<WriteFault>,
    mft: Lock<Option<MftStream>>,
}
#[derive(Default)]
struct WriteFault { fail_at: Option<usize>, sectors: Vec<u64> }
struct Base { total_clusters: u64 }
struct NtfsFileSystem { ntfs_data: NtfsData, base: Base }

fn read_mounted_sector(ntfs: &NtfsData, sector: u64, output: &mut [u8]) -> bool {
    let mut file = ntfs.file.borrow_mut();
    file.seek(SeekFrom::Start(sector * 512)).and_then(|_| file.read_exact(output)).is_ok()
}
fn write_mounted_sector(ntfs: &NtfsData, sector: u64, bytes: &[u8]) -> bool {
    let mut writes = ntfs.writes.borrow_mut();
    writes.sectors.push(sector);
    if writes.fail_at == Some(writes.sectors.len()) {
        return false;
    }
    let mut file = ntfs.file.borrow_mut();
    file.seek(SeekFrom::Start(sector * 512)).and_then(|_| file.write_all(bytes)).is_ok()
}
type MftRecordBuffer = Vec<u8>;

fn read_mft_record(ntfs: &NtfsData, number: u64) -> Option<MftRecordBuffer> {
    let mut record = vec![0; ntfs.mft_record_size as usize];
    let (sectors, count) = mft_record_sectors(ntfs, number)?;
    let read = sectors[..count].iter().zip(record.chunks_exact_mut(512))
        .all(|(&sector, bytes)| read_mounted_sector(ntfs, sector, bytes));
    (read && apply_fixup(&mut record)).then_some(record)
}

#[test]
fn stores_new_id_and_preserves_shared_records() {
    let path = std::env::var_os("NT61_SECURITY_VOLUME").unwrap();
    let mut file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
    let mut boot = [0; 512];
    file.read_exact(&mut boot).unwrap();
    let cluster_size = u32::from(boot[13]) * 512;
    let total_sectors = u64::from_le_bytes(boot[40..48].try_into().unwrap());
    let mft_start = u64::from_le_bytes(boot[48..56].try_into().unwrap()) * u64::from(boot[13]);
    let fs = NtfsFileSystem {
        ntfs_data: NtfsData { file: RefCell::new(file), cluster_size, hidden_sectors: 0,
            mft_start, mft_record_size: 1 << -(boot[64] as i8),
            volume_serial: u64::from_le_bytes(boot[72..80].try_into().unwrap()),
            writable: true, writes: RefCell::default(), mft: Lock(Mutex::new(None)) },
        base: Base { total_clusters: total_sectors / u64::from(boot[13]) },
    };
    let ntfs = &fs.ntfs_data;
    let sectors = u64::from(boot[13]);
    *ntfs.mft.lock() = Some(MftStream::from_record(&read_mft_record(ntfs, 0).unwrap(),
        sectors, mft_start / sectors, fs.base.total_clusters).unwrap());
    let target = std::env::var("NT61_SECURITY_TARGET").unwrap().parse().unwrap();
    let sibling = std::env::var("NT61_SECURITY_SIBLING").unwrap().parse().unwrap();
    let shared = security::read_descriptor_bytes(ntfs, 256).unwrap();
    let sibling_descriptor = security::read_file_security_descriptor(ntfs, sibling).unwrap();
    let original_target = security::read_file_security_descriptor(ntfs, target).unwrap();
    let identity = security_target::FileSecurityTarget::capture(ntfs, target).unwrap();
    assert_eq!(security::read_security_target_descriptor(ntfs, identity), Ok(original_target.clone()));
    if std::env::var_os("NT61_SECURITY_PROJECT_IMAGE").is_some() {
        assert_eq!(original_target, shared);
        assert_eq!(sibling_descriptor, shared);
        let mut replacement = shared.clone();
        replacement[3] |= 0x10;
        assert_ne!(replacement, shared);
        security::update_file_security_descriptor(&fs, identity, |_| Ok(replacement.clone()), || {
            ntfs.file.borrow().sync_all().map_err(|_| STATUS_UNSUCCESSFUL)
        }).unwrap();
        *ntfs.file.borrow_mut() = File::open(path).unwrap();
        assert_eq!(security::read_security_target_descriptor(ntfs, identity), Ok(replacement.clone()));
        assert_eq!(security::read_descriptor_bytes(ntfs, 257), Some(replacement));
        assert_eq!(security::read_file_security_descriptor(ntfs, sibling), Some(sibling_descriptor));
        return;
    }
    let mut reused = read_mft_record(ntfs, target).unwrap();
    reused[0x10] ^= 0x80;
    assert!(!identity.matches(ntfs, &reused));
    write_mft_record(ntfs, target, &reused).unwrap();
    assert_eq!(security::read_security_target_descriptor(ntfs, identity), Err(0xc0000008));
    assert_eq!(security::update_file_security_descriptor(&fs, identity, |_| {
        panic!("stale MFT reference authorized a different file")
    }, || panic!("stale MFT reference reached flush")), Err(0xc0000008));
    reused[0x10] ^= 0x80;
    write_mft_record(ntfs, target, &reused).unwrap();
    let mut replacement = shared.clone();
    replacement[3] ^= 0x10;
    let mut invalid = replacement.clone();
    invalid[16..20].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(security::intern_security_descriptor(&fs, &invalid, || panic!("invalid descriptor reached flush")), Err(0xc000000d));
    assert_eq!(security::intern_security_descriptor(&fs, &shared, || Ok(())), Ok(256));
    assert_eq!(security::update_file_security_descriptor(&fs, identity, |current| {
        assert_eq!(current, original_target);
        Err(0xc0000022)
    }, || panic!("denied update reached flush")), Err(0xc0000022));
    for failed_barrier in [1, 2, 3] {
        let mut count = 0;
        assert_eq!(security::update_file_security_descriptor(&fs, identity, |_| Ok(replacement.clone()), || {
            count += 1;
            if count == failed_barrier {
                assert_eq!(security::read_descriptor_bytes(ntfs, 258).is_some(), count > 1);
                assert_eq!(security::read_file_security_descriptor(ntfs, target) == Some(replacement.clone()), count == 3);
            }
            if count == failed_barrier { Err(0xc0000185) } else { Ok(()) }
        }), Err(0xc0000185));
        assert_eq!(security::read_descriptor_bytes(ntfs, 258).is_some(), failed_barrier == 3);
        assert_eq!(security::read_file_security_descriptor(ntfs, target), Some(original_target.clone()));
    }

    let indexed_replacement = replacement.clone();
    replacement[3] ^= 0x20;
    let base_image = std::fs::read(&path).unwrap();
    ntfs.writes.borrow_mut().sectors.clear();
    security::update_file_security_descriptor(&fs, identity, |_| Ok(replacement.clone()), || Ok(())).unwrap();
    let sectors = ntfs.writes.borrow().sectors.clone();
    let sectors_per_record = u64::from(ntfs.mft_record_size / 512);
    let secure_start = mft_start + system_records::SECURE * sectors_per_record;
    let target_start = mft_start + target * sectors_per_record;
    let target_write = sectors.iter().position(|&sector| sector == target_start).unwrap() + 1;
    assert_eq!(&sectors[2..target_write - 1],
        &(secure_start..secure_start + sectors_per_record).collect::<Vec<_>>());
    assert_eq!(&sectors[target_write - 1..],
        &(target_start..target_start + sectors_per_record).collect::<Vec<_>>());
    assert_ne!(sectors[0], sectors[1]);
    for failure in 1..=sectors.len() {
        std::fs::write(&path, &base_image).unwrap();
        *ntfs.writes.borrow_mut() = WriteFault { fail_at: Some(failure), sectors: Vec::new() };
        assert_eq!(security::update_file_security_descriptor(&fs, identity,
            |_| Ok(replacement.clone()), || Ok(())), Err(STATUS_UNSUCCESSFUL),
            "sector write {failure} should fail the operation");
        assert_eq!(security::read_security_target_descriptor(ntfs, identity), Ok(original_target.clone()));
        assert_eq!(security::read_file_security_descriptor(ntfs, sibling), Some(sibling_descriptor.clone()));
        assert_eq!(security::read_descriptor_bytes(ntfs, 258), Some(indexed_replacement.clone()));
        assert_eq!(security::read_descriptor_bytes(ntfs, 259),
            (failure >= target_write).then(|| replacement.clone()));
    }
    std::fs::write(&path, &base_image).unwrap();
    *ntfs.writes.borrow_mut() = WriteFault::default();
    let replacement = indexed_replacement;
    let mut barriers = 0;
    security::update_file_security_descriptor(&fs, identity, |_| Ok(replacement.clone()), || {
        barriers += 1;
        ntfs.file.borrow().sync_all().map_err(|_| STATUS_UNSUCCESSFUL)
    }).unwrap();
    assert_eq!(barriers, 2);
    assert_eq!(security::intern_security_descriptor(&fs, &replacement, || Ok(())), Ok(258));
    assert_eq!(security::read_descriptor_bytes(ntfs, 256), Some(shared));
    *ntfs.file.borrow_mut() = File::open(path).unwrap();
    assert_eq!(security::read_security_target_descriptor(ntfs, identity), Ok(replacement));
    assert_eq!(security::read_file_security_descriptor(ntfs, sibling), Some(sibling_descriptor));
}
'''


class NtfsSecurityChecks(unittest.TestCase):
    def run_harness(self, work, image, target, sibling, project=False):
        security_functions = production_functions(
            "security.rs", "read_security_descriptor", "read_descriptor_bytes", "read_file_security_descriptor",
            "descriptor_for_record", "read_security_target_record", "read_security_target_descriptor",
            "update_file_security_descriptor", "intern_security_descriptor",
            "valid_stored_descriptor", "parse_sds_descriptor",
        )
        security = (NTFS / "security.rs").read_text()
        descriptor_fields = re.search(r"(?ms)^pub struct NtfsSecurityDescriptor \{.*?^}", security)[0]
        harness = work / "check.rs"
        harness.write_text(HARNESS + f'\n#[path = "{ROOT / "crates/boot-types/src/ntfs.rs"}"] mod ntfs;\n' + "\n".join(
            f'#[path = "{NTFS / module}.rs"] mod {module};'
            for module in ("nonresident_stream", "standard_security", "security_target", "relative_security_descriptor")
        ) + "\n" + production_functions(
            "mod.rs", "prepare_fixup_for_write", "apply_fixup", "write_mft_record", "read_nonresident_range", "mft_record_sectors",
        ) + '\nmod security {\nuse super::{NTSTATUS, security_target::FileSecurityTarget};\ntype SecurityId = u32;\nconst DEFAULT_SECURITY_ID: u32 = 256;\n'
            f'#[path = "{NTFS / "bootstrap_security.rs"}"] mod bootstrap_security;\n'
            f'#[path = "{NTFS / "secure_stream.rs"}"] mod secure_stream;\n'
            + descriptor_fields + '\nimpl NtfsSecurityDescriptor { fn calculate_hash(&mut self) {} }\n'
            + security_functions.replace("fn read_descriptor_bytes(", "pub(super) fn read_descriptor_bytes(", 1)
            + "\n}")
        binary = work / "check"
        subprocess.run(["rustc", "--test", "--edition=2021", harness, "-o", binary], check=True)
        env = {**os.environ, "NT61_SECURITY_VOLUME": str(image),
               "NT61_SECURITY_TARGET": str(target), "NT61_SECURITY_SIBLING": str(sibling)}
        if project:
            env["NT61_SECURITY_PROJECT_IMAGE"] = "1"
        subprocess.run([binary], check=True, env=env)

    def test_constructed_volume_bootstraps_descriptor_and_appends(self):
        builder = pathlib.Path(os.environ.get("NT61_BUILD_TOOL", ROOT / "target/debug/build-tool"))
        if not builder.is_file() or not shutil.which("rustc"):
            self.skipTest("build-tool and rustc are required")
        with tempfile.TemporaryDirectory() as directory:
            work = pathlib.Path(directory)
            image = work / "volume.img"
            subprocess.run([builder, "--format", "-f", "ntfs", "--size-mb", "16", "--image", image], check=True)
            payload = work / "contents"
            payload.write_bytes(b"original file data\n")
            for name in ("target.bin", "sibling.bin"):
                subprocess.run([builder, "--cp", "--src", payload, "--dst", f"{image}:/{name}"], check=True)
            self.run_harness(work, image, 32, 33, project=True)

    def test_nonresident_descriptor_and_file_reopen(self):
        for tool in ("mkntfs", "ntfscp", "ntfsinfo", "ntfscat", "rustc"):
            if not shutil.which(tool):
                self.skipTest(f"{tool} is required")
        with tempfile.TemporaryDirectory() as directory:
            work = pathlib.Path(directory)
            image = work / "volume.ntfs"
            with image.open("wb") as target:
                target.truncate(24 * 1024 * 1024)
            subprocess.run(["mkntfs", "-FQ", image], check=True, capture_output=True)
            payload = work / "contents"
            payload.write_bytes(b"original file data\n")
            inodes = {}
            for name in ("target.bin", "sibling.bin"):
                path = f"/{name}"
                subprocess.run(["ntfscp", image, payload, path], check=True, capture_output=True)
                result = subprocess.check_output(["ntfsinfo", "-F", path, image], text=True)
                inodes[name] = re.search(r"Dumping Inode (\d+)", result)[1]

            self.run_harness(work, image, inodes["target.bin"], inodes["sibling.bin"])

            result = subprocess.check_output(["ntfsinfo", "-F", "/target.bin", image], text=True)
            self.assertRegex(result, r"Security ID:\s+258 \(0x102\)")
            result = subprocess.check_output(["ntfsinfo", "-vi", "9", image], text=True, stderr=subprocess.DEVNULL)
            self.assertEqual(len(re.findall(r"Key security id:\s+258 \(0x102\)", result)), 2)
            sds = subprocess.check_output(["ntfscat", "-a", "128", "-n", "$SDS", "-i", "9", image])
            offset = 256
            length = int.from_bytes(sds[offset + 16:offset + 20], "little")
            self.assertEqual(int.from_bytes(sds[offset + 4:offset + 8], "little"), 258)
            mirror = offset + 256 * 1024
            self.assertEqual(sds[offset:offset + length], sds[mirror:mirror + length])
            for name in ("target.bin", "sibling.bin"):
                self.assertEqual(subprocess.check_output(["ntfscat", image, f"/{name}"]), payload.read_bytes())


if __name__ == "__main__":
    unittest.main()
