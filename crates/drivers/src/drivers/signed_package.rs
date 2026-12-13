use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use super::{
    ci::{validate_driver_catalog_members, DriverPackageError, DriverPackagePayload},
    package::{Architecture, CopyFile, DependencyPlan, Error, Inf, InfSet, Model, Service, Target},
};
use crate::crypto::catalog::TrustPolicy;
use nt61_boot_types::unicode::uppercase_unit;

#[derive(Debug, PartialEq, Eq)]
pub enum VerificationError {
    Plan(Error),
    MissingCatalog(String),
    MissingPayload {
        inf: String,
        source: String,
    },
    RejectedCatalog {
        inf: String,
        error: DriverPackageError,
    },
    ConflictingDestination {
        directory_id: u32,
        subdirectory: String,
        name: String,
    },
    UnsupportedDestination(u32),
    UnresolvedDriverImage(String),
    IncompatibleDriverImage(String),
    ConflictingDriverImage(String),
    ConflictingDriverService(String),
}

pub struct VerifiedPackage<'bytes> {
    plan: DependencyPlan,
    copies: Vec<(CopyFile, String, &'bytes [u8])>,
    drivers: BTreeMap<Vec<u16>, usize>,
}

struct VerifiedFile<'bytes> {
    inf: String,
    source: String,
    bytes: &'bytes [u8],
}

impl<'bytes> VerifiedPackage<'bytes> {
    pub fn plan(&self) -> &DependencyPlan {
        &self.plan
    }

    pub fn copies(&self) -> impl Iterator<Item = (&CopyFile, &'bytes [u8])> {
        self.copies.iter().map(|(copy, _, bytes)| (copy, *bytes))
    }

    pub fn resolved_copies(&self) -> impl Iterator<Item = (&str, u32, &'bytes [u8])> {
        self.copies
            .iter()
            .map(|(copy, path, bytes)| (path.as_str(), copy.flags, *bytes))
    }

    pub fn driver_image(&self, service: &str) -> Option<&'bytes [u8]> {
        let copy = self.drivers.get(&windows_name_key(service))?;
        Some(self.copies[*copy].2)
    }

    pub fn driver_path(&self, service: &str) -> Option<&str> {
        let copy = self.drivers.get(&windows_name_key(service))?;
        Some(&self.copies[*copy].1)
    }
}

pub fn verify<'bytes>(
    documents: &[(&str, &[u8])],
    root: &str,
    model: &Model,
    target: Target,
    device_ids: &[&str],
    load: impl Fn(&str, &str) -> Option<&'bytes [u8]>,
    policy: &TrustPolicy<'_>,
) -> Result<VerifiedPackage<'bytes>, VerificationError> {
    if documents.len() > 64 {
        return Err(VerificationError::Plan(Error::Limit));
    }
    let parsed = documents
        .iter()
        .map(|(_, bytes)| Inf::parse(bytes))
        .collect::<Result<Vec<_>, _>>()
        .map_err(VerificationError::Plan)?;
    let named = documents
        .iter()
        .zip(&parsed)
        .map(|((name, _), inf)| (*name, inf))
        .collect::<Vec<_>>();
    let (plan, groups) = InfSet::new(&named)
        .and_then(|set| set.resolve_catalog_members(root, model, target, device_ids))
        .map_err(VerificationError::Plan)?;
    let mut files = Vec::new();
    for group in groups {
        let inf_bytes = documents
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&group.inf))
            .map(|(_, bytes)| *bytes)
            .ok_or(VerificationError::Plan(Error::MissingInclude))?;
        let catalog = load(&group.inf, &group.catalog)
            .ok_or_else(|| VerificationError::MissingCatalog(group.inf.clone()))?;
        let mut payloads = Vec::new();
        for source in group.copy_sources {
            let bytes =
                load(&group.inf, &source).ok_or_else(|| VerificationError::MissingPayload {
                    inf: group.inf.clone(),
                    source: source.clone(),
                })?;
            let requires_pe = plan
                .sections
                .iter()
                .filter(|section| section.inf.eq_ignore_ascii_case(&group.inf))
                .flat_map(|section| &section.plan.copies)
                .any(|copy| {
                    copy.source.eq_ignore_ascii_case(&source) && is_executable(&copy.destination)
                });
            payloads.push(
                if bytes.starts_with(b"MZ") || requires_pe || is_executable(&source) {
                    DriverPackagePayload::PeImage(bytes)
                } else {
                    DriverPackagePayload::RawFile(bytes)
                },
            );
            files.push(VerifiedFile {
                inf: group.inf.clone(),
                source,
                bytes,
            });
        }
        validate_driver_catalog_members(inf_bytes, &payloads, catalog, policy).map_err(
            |error| VerificationError::RejectedCatalog {
                inf: group.inf,
                error,
            },
        )?;
    }
    let mut copies: Vec<(CopyFile, String, &'bytes [u8])> = Vec::new();
    let mut destinations = BTreeMap::<Vec<u16>, usize>::new();
    for section in &plan.sections {
        for copy in &section.plan.copies {
            let bytes = files
                .iter()
                .find(|file| {
                    file.inf.eq_ignore_ascii_case(&section.inf)
                        && file.source.eq_ignore_ascii_case(&copy.source)
                })
                .ok_or_else(|| VerificationError::MissingPayload {
                    inf: section.inf.clone(),
                    source: copy.source.clone(),
                })?
                .bytes;
            let path =
                resolve_destination(copy.directory_id, &copy.subdirectory, &copy.destination)
                    .ok_or(VerificationError::UnsupportedDestination(copy.directory_id))?;
            let destination = windows_name_key(&path);
            if let Some(&index) = destinations.get(&destination) {
                let (previous, _, previous_bytes) = &copies[index];
                if previous.flags != copy.flags || *previous_bytes != bytes {
                    return Err(VerificationError::ConflictingDestination {
                        directory_id: copy.directory_id,
                        subdirectory: copy.subdirectory.clone(),
                        name: copy.destination.clone(),
                    });
                }
                continue;
            }
            destinations.insert(destination, copies.len());
            copies.push((copy.clone(), path, bytes));
        }
    }
    let mut driver_services: BTreeMap<Vec<u16>, (usize, &Service)> = BTreeMap::new();
    for service in plan
        .sections
        .iter()
        .flat_map(|section| &section.plan.services)
    {
        if !matches!(service.service_type, 1 | 2) {
            continue;
        }
        let unresolved = || VerificationError::UnresolvedDriverImage(service.name.clone());
        let destination = driver_destination(service).ok_or_else(unresolved)?;
        let copy = *destinations.get(&destination).ok_or_else(unresolved)?;
        let bytes = copies[copy].2;
        let machine = match target.architecture {
            Architecture::X86 => 0x014c,
            Architecture::Amd64 => 0x8664,
        };
        if nt61_boot_types::boot_image::validate_native_driver_layout(bytes, machine).is_err() {
            return Err(VerificationError::IncompatibleDriverImage(
                service.name.clone(),
            ));
        }
        let key = windows_name_key(&service.name);
        if let Some(&(previous_copy, previous)) = driver_services.get(&key) {
            if previous_copy != copy {
                return Err(VerificationError::ConflictingDriverImage(
                    service.name.clone(),
                ));
            }
            if (
                previous.flags,
                previous.service_type,
                previous.start_type,
                previous.error_control,
            ) != (
                service.flags,
                service.service_type,
                service.start_type,
                service.error_control,
            ) || previous.load_order_group.as_deref().map(windows_name_key)
                != service.load_order_group.as_deref().map(windows_name_key)
            {
                return Err(VerificationError::ConflictingDriverService(
                    service.name.clone(),
                ));
            }
        } else {
            driver_services.insert(key, (copy, service));
        }
    }
    let drivers = driver_services
        .into_iter()
        .map(|(name, (copy, _))| (name, copy))
        .collect();
    Ok(VerifiedPackage {
        plan,
        copies,
        drivers,
    })
}

fn resolve_destination(directory_id: u32, subdirectory: &str, filename: &str) -> Option<String> {
    let directory = match directory_id {
        10 => r"\Windows",
        11 => r"\Windows\System32",
        12 => r"\Windows\System32\drivers",
        17 => r"\Windows\Inf",
        _ => return None,
    };
    Some(if subdirectory.is_empty() {
        format!(r"{directory}\{filename}")
    } else {
        format!(r"{directory}\{subdirectory}\{filename}")
    })
}

fn windows_name_key(value: &str) -> Vec<u16> {
    value.encode_utf16().map(uppercase_unit).collect()
}

fn driver_destination(service: &Service) -> Option<Vec<u16>> {
    let (directory_id, path) = service
        .binary
        .strip_prefix('%')
        .and_then(|binary| binary.split_once("%\\"))?;
    let (subdirectory, filename) = path.rsplit_once('\\').unwrap_or(("", path));
    if !is_executable(filename) {
        return None;
    }
    let path = resolve_destination(directory_id.parse().ok()?, subdirectory, filename)?;
    Some(windows_name_key(&path))
}

fn is_executable(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, suffix)| {
        ["sys", "dll", "exe", "ocx", "cpl", "efi", "drv", "scr"]
            .iter()
            .any(|extension| suffix.eq_ignore_ascii_case(extension))
    })
}
