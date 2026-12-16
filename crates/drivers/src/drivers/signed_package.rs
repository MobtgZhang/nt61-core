use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::cmp::Reverse;

use super::{
    ci::{
        validate_cbs_driver_catalog_members, validate_driver_catalog_members, DriverPackageError,
        DriverPackagePayload,
    },
    package::{
        Architecture, CopyFile, DependencyPlan, Error, Inf, InfSet, Model, PciIdentity, Service,
        Target,
    },
};
use crate::crypto::catalog::TrustPolicy;
use nt61_boot_types::unicode::uppercase_unit;

#[path = "signed_package/sp1_display.rs"]
mod sp1_display;
pub use sp1_display::SP1_AMD64_DISPLAY_CATALOG;

#[derive(Debug, PartialEq, Eq)]
pub enum VerificationError {
    Plan(Error),
    MissingSp1Inf(&'static str),
    MissingCatalog(String),
    MissingPayload {
        inf: String,
        source: String,
    },
    UnexpectedSp1File {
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
    verify_package(
        documents, root, model, target, device_ids, load, policy, false,
    )
}

/// Prepare an exact Windows 7 SP1 AMD64 in-box display package for installation.
/// Each original file is pinned by package and source name, then authenticated
/// against the Windows client drivers CBS catalog under the supplied policy.
pub fn verify_sp1_amd64_display<'bytes>(
    documents: &[(&str, &[u8])],
    root: &str,
    model: &Model,
    device_ids: &[&str],
    load: impl Fn(&str, &str) -> Option<&'bytes [u8]>,
    policy: &TrustPolicy<'_>,
) -> Result<VerifiedPackage<'bytes>, VerificationError> {
    verify_package(
        documents,
        root,
        model,
        Target::SP1_AMD64,
        device_ids,
        load,
        policy,
        true,
    )
}

/// Resolve the original in-box display binding for a PCI adapter and authenticate
/// the chosen package. All four INFs are read from the same pinned media set and
/// share one catalog, so only the feature, ID, date and version determine rank.
pub fn verify_sp1_amd64_display_for_pci<'bytes>(
    pci: PciIdentity,
    load: impl Fn(&str, &str) -> Option<&'bytes [u8]>,
    policy: &TrustPolicy<'_>,
) -> Result<VerifiedPackage<'bytes>, VerificationError> {
    if pci.class >> 16 != 3 {
        return Err(VerificationError::Plan(Error::NoMatch));
    }
    let device_ids = pci.match_ids();
    let ids: Vec<_> = device_ids.iter().map(String::as_str).collect();
    let mut documents = Vec::new();
    let mut best: Option<(_, &str, String, Model)> = None;
    let mut tied = false;
    let target = Target::SP1_AMD64;
    for name in ["display.inf", "igdlh.inf", "atiilhag.inf", "nv_LH.inf"] {
        let bytes = load(name, name).ok_or(VerificationError::MissingSp1Inf(name))?;
        require_sp1_file(name, name, bytes)?;
        documents.push((name, bytes));
        let inf = Inf::parse(bytes).map_err(VerificationError::Plan)?;
        let version = inf.version(target).map_err(VerificationError::Plan)?;
        let mut date = [0u16; 3];
        for (out, part) in date.iter_mut().zip(version.driver_date.split('/')) {
            *out = part
                .parse()
                .map_err(|_| VerificationError::Plan(Error::InvalidVersion))?;
        }
        for model in inf.matching_models(target, &ids).map_err(VerificationError::Plan)? {
            let Some(identifier) = pci.identifier_score(&model) else {
                continue;
            };
            let install = match inf.plan(&model, target, &ids) {
                Ok(install) => install,
                Err(Error::Excluded) => continue,
                Err(error) => return Err(VerificationError::Plan(error)),
            };
            let features = install
                .pending
                .iter()
                .find(|directive| {
                    directive.section.eq_ignore_ascii_case(&install.install_section)
                        && directive.key.eq_ignore_ascii_case("FeatureScore")
                })
                .and_then(|directive| match directive.fields.as_slice() {
                    [field] if field.len() == 2 => u8::from_str_radix(field, 16).ok(),
                    _ => None,
                })
                .ok_or(VerificationError::Plan(Error::Syntax))?;
            let rank = (
                features,
                identifier,
                Reverse([date[2], date[0], date[1]]),
                Reverse(version.driver_version),
            );
            if let Some((old_rank, old_name, old_section, _)) = &best {
                if rank > *old_rank {
                    continue;
                }
                if rank == *old_rank {
                    tied |= name != *old_name
                        || !install.install_section.eq_ignore_ascii_case(old_section);
                    continue;
                }
            }
            best = Some((rank, name, install.install_section, model));
            tied = false;
        }
    }
    if tied {
        return Err(VerificationError::Plan(Error::Ambiguous));
    }
    let (_, name, _, model) = best.ok_or(VerificationError::Plan(Error::NoMatch))?;
    verify_sp1_amd64_display(&documents, name, &model, &ids, load, policy)
}

fn verify_package<'bytes>(
    documents: &[(&str, &[u8])],
    root: &str,
    model: &Model,
    target: Target,
    device_ids: &[&str],
    load: impl Fn(&str, &str) -> Option<&'bytes [u8]>,
    policy: &TrustPolicy<'_>,
    sp1_display: bool,
) -> Result<VerifiedPackage<'bytes>, VerificationError> {
    if documents.len() > 64 {
        return Err(VerificationError::Plan(Error::Limit));
    }
    if sp1_display {
        for &(name, bytes) in documents {
            require_sp1_file(name, name, bytes)?;
        }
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
        .and_then(|set| {
            set.resolve_catalog_members_with(root, model, target, device_ids, |_| {
                sp1_display.then_some(SP1_AMD64_DISPLAY_CATALOG)
            })
        })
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
        if sp1_display && !sp1_display::is_original_catalog(catalog) {
            return Err(unexpected_sp1_file(&group.inf, &group.catalog));
        }
        let mut payloads = Vec::new();
        for source in group.copy_sources {
            let bytes =
                load(&group.inf, &source).ok_or_else(|| VerificationError::MissingPayload {
                    inf: group.inf.clone(),
                    source: source.clone(),
                })?;
            if sp1_display {
                require_sp1_file(&group.inf, &source, bytes)?;
            }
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
        let verify_catalog = if sp1_display {
            validate_cbs_driver_catalog_members
        } else {
            validate_driver_catalog_members
        };
        verify_catalog(inf_bytes, &payloads, catalog, policy).map_err(|error| {
            VerificationError::RejectedCatalog {
                inf: group.inf,
                error,
            }
        })?;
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

fn require_sp1_file(inf: &str, source: &str, bytes: &[u8]) -> Result<(), VerificationError> {
    if !sp1_display::is_original_file(inf, source, bytes) {
        return Err(unexpected_sp1_file(inf, source));
    }
    Ok(())
}

fn unexpected_sp1_file(inf: &str, source: &str) -> VerificationError {
    VerificationError::UnexpectedSp1File {
        inf: inf.into(),
        source: source.into(),
    }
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
