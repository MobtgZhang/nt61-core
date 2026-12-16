use crate::crypto::hash::sha256;

pub const SP1_AMD64_DISPLAY_CATALOG: &str =
    "Microsoft-Windows-Client-Drivers-Package~31bf3856ad364e35~amd64~~6.1.7601.17514.cat";

const CATALOG_SHA256: &str = "94d68407eeaa51dcc3bef9e6490774ba56e90e0dbea738858e3bc559670cda67";
const FILES: &str = include_str!("sp1_display.sha256");

pub(super) fn is_original_catalog(bytes: &[u8]) -> bool {
    matches_digest(bytes, CATALOG_SHA256)
}

pub(super) fn is_original_file(inf: &str, source: &str, bytes: &[u8]) -> bool {
    FILES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .any(|line| {
            let mut columns = line.split_ascii_whitespace();
            let (Some(package), Some(file), Some(digest)) =
                (columns.next(), columns.next(), columns.next())
            else {
                return false;
            };
            package.eq_ignore_ascii_case(inf)
                && file.eq_ignore_ascii_case(source)
                && matches_digest(bytes, digest)
        })
}

fn matches_digest(bytes: &[u8], expected: &str) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    expected.len() == 64
        && sha256(bytes)
            .iter()
            .zip(expected.as_bytes().chunks_exact(2))
            .all(|(&byte, pair)| {
                pair == [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0x0f)]]
            })
}
