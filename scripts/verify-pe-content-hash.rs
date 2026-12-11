//! Offline production PE content hash tool. Does not validate signatures/trust.
//! rustc --edition=2021 scripts/verify-pe-content-hash.rs -o /tmp/nt61-pe-hash
#![allow(dead_code)]
#[path = "../crates/crypto/src/crypto/hash.rs"]
mod hash;
use hash::{Sha1, Sha256};
#[path = "../crates/drivers/src/drivers/ci/image_hash.rs"]
mod image_hash;
fn main() {
    let mut failed = false;
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path).unwrap();
        match image_hash::compute_pe_hash(&bytes) {
            Ok(digest) => {
                for byte in digest {
                    print!("{byte:02x}");
                }
                println!("  {path}");
            }
            Err(e) => {
                eprintln!("{path}: {e:?}");
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}
