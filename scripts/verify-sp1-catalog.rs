//! Offline probe of production catalog verification. No Windows trust policy.
//! rustc --edition=2021 -O scripts/verify-sp1-catalog.rs -o build/verify-sp1-catalog
#![allow(dead_code)]
extern crate alloc;
#[path = "../crates/crypto/src/crypto/catalog/mod.rs"]
pub mod catalog;
#[path = "../crates/crypto/src/crypto/hash.rs"]
pub mod hash;
#[path = "../crates/crypto/src/crypto/rsa.rs"]
pub mod rsa;
mod crypto {
    pub use crate::{hash, rsa};
    pub mod csprng {
        pub fn fill(_: &mut [u8]) -> bool {
            panic!("verification must not request entropy")
        }
    }
}
use catalog::Catalog;
fn main() {
    let mut failed = false;
    for path in std::env::args().skip(1) {
        let result = std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| {
                let catalog = Catalog::parse(&bytes).map_err(|e| format!("parse: {e:?}"))?;
                let evidence = catalog
                    .verify_signatures()
                    .map_err(|e| format!("signature: {e:?}"))?;
                Ok(evidence)
            });
        match result {
            Ok(e) => println!("{path}: integrity verified; members={}; certs={}; timestamp={:?}; trust=NOT_EVALUATED", e.member_count, e.certificate_count, e.timestamp),
            Err(e) => { eprintln!("{path}: {e}"); failed = true; }
        }
    }
    if failed {
        std::process::exit(1);
    }
}
