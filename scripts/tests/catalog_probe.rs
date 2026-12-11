//! Host test adapter over the production no_std catalog/CI modules.
#![allow(dead_code)]
extern crate alloc;
#[path = "../../crates/crypto/src/crypto/catalog/mod.rs"]
pub mod catalog;
#[path = "../../crates/crypto/src/crypto/hash.rs"]
pub mod hash;
#[path = "../../crates/crypto/src/crypto/rsa.rs"]
pub mod rsa;
mod crypto {
    pub use crate::{catalog, hash, rsa};
    pub mod csprng {
        pub fn fill(_: &mut [u8]) -> bool {
            panic!("verification requested entropy")
        }
    }
}
#[path = "../../crates/drivers/src/drivers/ci/mod.rs"]
mod ci;
use catalog::{Catalog, EvaluationTime, RevocationStatus, TrustPolicy};
fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).expect("read fixture")
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args[1] == "rsa" {
        let key = rsa::RsaPublicKey {
            n: rsa::BigUint::from_bytes(&read(&args[2])),
            e: rsa::BigUint::from(65537),
        };
        println!("{}", key.verify_pkcs1v15(&read(&args[3]), &read(&args[4])));
        return;
    }
    if args[1] == "hash" {
        let image = read(&args[2]);
        println!("{:02x?}", ci::compute_pe_sha1(&image));
        println!("{:02x?}", ci::compute_pe_hash(&image));
        return;
    }
    let bytes = read(&args[2]);
    let result = (|| -> Result<String, String> {
        let catalog = Catalog::parse(&bytes).map_err(|e| format!("{e:?}"))?;
        if args[1] == "members" {
            catalog.verify_signatures().map_err(|e| format!("{e:?}"))?;
            for member in catalog.members() {
                let member = member.map_err(|e| format!("{e:?}"))?;
                print!("{:?} {:?} ", member.kind, member.algorithm);
                for byte in member.digest {
                    print!("{byte:02x}");
                }
                println!();
            }
            return Ok("integrity only; trust NOT_EVALUATED".into());
        }
        if args[1] == "integrity" {
            let e = catalog.verify_signatures().map_err(|e| format!("{e:?}"))?;
            return Ok(format!(
                "members={} certs={} timestamp={:?}",
                e.member_count, e.certificate_count, e.timestamp
            ));
        }
        let root = if args[3] == "-" {
            Vec::new()
        } else {
            read(&args[3])
        };
        let anchors = if root.is_empty() {
            Vec::new()
        } else {
            vec![root.as_slice()]
        };
        let time: &[u8; 15] = args[4].as_bytes().try_into().unwrap();
        let status = match args[5].as_str() {
            "good" => RevocationStatus::Good,
            "revoked" => RevocationStatus::Revoked,
            _ => RevocationStatus::Unknown,
        };
        let crls: Vec<_> = if args[5] == "crls" {
            args[8..].iter().map(|path| read(path)).collect()
        } else {
            Vec::new()
        };
        let crl_refs: Vec<_> = crls.iter().map(|bytes| bytes.as_slice()).collect();
        let crl_set = catalog::CrlSet::parse(&crl_refs).map_err(|e| format!("{e:?}"))?;
        // Fixed statuses are synthetic test responses; crls uses authenticated
        // evidence from the production CRL implementation.
        let revocation = |cert: &[u8], issuer: &[u8], time: u64| {
            if args[5] == "crls" {
                crl_set.status(cert, issuer, time)
            } else {
                status
            }
        };
        let policy = TrustPolicy {
            anchors: &anchors,
            evaluation_time: EvaluationTime::from_utc(time).map_err(|e| format!("{e:?}"))?,
            allow_legacy_md5: args[6] == "legacy",
            revocation: &revocation,
        };
        if args.len() > 7 && args[7] != "-" {
            let image = read(&args[7]);
            return ci::validate_pe_image_with_catalog(&image, &bytes, &policy)
                .map(|e| format!("image {:?}", e.algorithm))
                .map_err(|e| format!("{e:?}"));
        }
        catalog
            .authenticate(&policy)
            .map(|_| "authenticated".into())
            .map_err(|e| format!("{e:?}"))
    })();
    match result {
        Ok(e) => println!("OK {e}"),
        Err(e) => {
            println!("ERR {e}");
            std::process::exit(1);
        }
    }
}
