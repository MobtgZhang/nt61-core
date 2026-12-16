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
use nt61_driver_package as package;
#[path = "../../crates/drivers/src/drivers/signed_package.rs"]
mod signed_package;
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
        if args[1] == "package" {
            let inf = read(&args[7]);
            let image = read(&args[8]);
            let resource = read(&args[9]);
            let payloads = [
                ci::DriverPackagePayload::PeImage(&image),
                ci::DriverPackagePayload::RawFile(&resource),
            ];
            return ci::validate_driver_package(&inf, &payloads, &bytes, &policy)
                .map(|()| "package validated".into())
                .map_err(|error| format!("{error:?}"));
        }
        if args[1] == "resolved-package" {
            let directory = std::path::Path::new(&args[7]);
            let load = |name| std::fs::read(directory.join(name)).unwrap();
            let root_inf = load("root.inf");
            let base_inf = load("base.inf");
            let base_cat = load("base.cat");
            let image = load("driver.sys");
            let resource = std::fs::read(directory.join("resource.bin")).ok();
            let alternate = std::fs::read(directory.join("alternate.sys")).ok();
            let target = package::Target::SP1_AMD64;
            let model = package::Inf::parse(&root_inf).unwrap().models(target).unwrap().remove(0);
            let verified = signed_package::verify(
                &[("root.inf", &root_inf), ("base.inf", &base_inf)],
                "root.inf", &model, target, &["ROOT\\TEST"],
                |inf, name| match (inf, name) {
                    ("root.inf", "root.cat") => Some(bytes.as_slice()),
                    ("base.inf", "base.cat") => Some(base_cat.as_slice()),
                    ("base.inf", "driver.sys") => Some(image.as_slice()),
                    ("root.inf", "alternate.sys") => alternate.as_deref(),
                    ("root.inf", "resource.bin") => resource.as_deref(),
                    _ => None,
                },
                &policy,
            ).map_err(|error| format!("{error:?}"))?;
            assert_eq!(verified.copies().count(), 2);
            assert!(verified.resolved_copies().any(|(path, _, bytes)| {
                path.eq_ignore_ascii_case(r"\Windows\System32\drivers\driver.sys")
                    && bytes == image.as_slice()
            }));
            assert!(core::ptr::eq(verified.driver_image("TEST").unwrap(), image.as_slice()));
            assert_eq!(verified.driver_path("TEST"), Some(r"\Windows\System32\drivers\driver.sys"));
            return Ok("resolved package validated".into());
        }
        if args[1] == "sp1-display" {
            use std::{collections::BTreeMap, path::Path};
            let directory = Path::new(&args[7]);
            let inf_name = &args[8];
            let ids: Vec<_> = args[9..].iter().map(String::as_str).collect();
            let mut files = BTreeMap::<String, Vec<u8>>::new();
            for entry in std::fs::read_dir(directory).map_err(|error| error.to_string())? {
                let entry = entry.map_err(|error| error.to_string())?;
                if entry.path().is_file() {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    let contents = std::fs::read(entry.path()).map_err(|error| error.to_string())?;
                    if files.insert(name, contents).is_some() {
                        return Err("duplicate source file".into());
                    }
                }
            }
            let inf_bytes = files.get(&inf_name.to_ascii_lowercase()).ok_or("missing INF")?;
            let inf = package::Inf::parse(inf_bytes).map_err(|error| format!("{error:?}"))?;
            let model = inf
                .matching_models(package::Target::SP1_AMD64, &ids)
                .map_err(|error| format!("{error:?}"))?
                .into_iter()
                .next()
                .ok_or("no matching model")?;
            let package = signed_package::verify_sp1_amd64_display(
                &[(inf_name, inf_bytes)], inf_name, &model, &ids,
                |_, name| {
                    if name == signed_package::SP1_AMD64_DISPLAY_CATALOG {
                        Some(bytes.as_slice())
                    } else {
                        files.get(&name.to_ascii_lowercase()).map(Vec::as_slice)
                    }
                },
                &policy,
            ).map_err(|error| format!("{error:?}"))?;
            let paths: Vec<_> = package.resolved_copies().map(|(path, _, _)| path).collect();
            return Ok(format!("SP1 display package validated {paths:?}"));
        }
        if args[1] == "sp1-display-pci" {
            use std::{collections::BTreeMap, path::Path};
            let store = Path::new(&args[7]);
            let parts: Vec<_> = args[8]
                .split(':')
                .map(|part| u32::from_str_radix(part, 16).map_err(|err| err.to_string()))
                .collect::<Result<_, _>>()?;
            let &[vendor, device, subsystem, revision, class] = parts.as_slice() else {
                return Err("expected VEN:DEV:SUBSYS:REV:CLASS".into());
            };
            let pci = package::PciIdentity {
                vendor: vendor.try_into().map_err(|_| "invalid vendor")?,
                device: device.try_into().map_err(|_| "invalid device")?,
                subsystem: (subsystem != 0).then_some((subsystem as u16, (subsystem >> 16) as u16)),
                revision: revision.try_into().map_err(|_| "invalid revision")?,
                class,
            };
            let mut files = BTreeMap::new();
            for entry in std::fs::read_dir(store).map_err(|err| err.to_string())? {
                let entry = entry.map_err(|err| err.to_string())?;
                let folder = entry.file_name().to_string_lossy().to_ascii_lowercase();
                let Some((inf, _)) = folder.split_once("_amd64_neutral_") else {
                    continue;
                };
                if !matches!(inf, "display.inf" | "igdlh.inf" | "atiilhag.inf" | "nv_lh.inf") {
                    continue;
                }
                for source in std::fs::read_dir(entry.path()).map_err(|err| err.to_string())? {
                    let source = source.map_err(|err| err.to_string())?;
                    if !source.path().is_file() {
                        continue;
                    }
                    let name = source.file_name().to_string_lossy().to_ascii_lowercase();
                    let contents = std::fs::read(source.path()).map_err(|err| err.to_string())?;
                    if files.insert((inf.to_owned(), name), contents).is_some() {
                        return Err("duplicate source file".into());
                    }
                }
            }
            let verified = signed_package::verify_sp1_amd64_display_for_pci(
                pci,
                |inf, source| {
                    if source == signed_package::SP1_AMD64_DISPLAY_CATALOG {
                        Some(bytes.as_slice())
                    } else {
                        files.get(&(inf.to_ascii_lowercase(), source.to_ascii_lowercase()))
                            .map(Vec::as_slice)
                    }
                },
                &policy,
            ).map_err(|err| format!("{err:?}"))?;
            let section = verified.plan().sections.first().ok_or("missing selected section")?;
            let service = section.plan.services.iter().find(|service| service.flags & 2 != 0)
                .ok_or("missing associated display service")?;
            return Ok(format!("{} {} {}", section.inf, section.plan.install_section,
                verified.driver_path(&service.name).ok_or("missing verified KMD")?));
        }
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
