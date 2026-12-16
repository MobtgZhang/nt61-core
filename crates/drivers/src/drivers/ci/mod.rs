//! Code Integrity (ci.dll)
//
//! Implements checked PE content hashing and explicit digest authorization.
//! Catalog verification requires explicit anchors, time and revocation policy.
//! Windows CI ABI and installation/loader integration remain separate work.
//
//! Code Integrity uses the WDK driver naming convention
//! (CiInitialize, IMAGE_POLICY, ...).
//
//! Key responsibilities:
//!   * policy initialization and query
//!   * explicit trusted-digest validation before image execution
//!   * standard SHA-256 file and PE content digests
//!   * checked Authenticode content exclusions (no signature verification)
//
//!     When code integrity detects a violation, it returns
//!     `STATUS_INVALID_IMAGE_HASH` for content without an explicitly trusted
//!     digest, or `STATUS_INVALID_IMAGE_FORMAT` for malformed PE content.
//
//!     Clean-room implementation. Spec source: Windows Internals 6th ed.
//!     ch.10 (Code Integrity), WDK documentation.

/// CI policy flags.
pub const CI_POLICY_ENABLED: u32 = 0x00000001;
pub const CI_POLICY_DRIVER_ENFORCEMENT: u32 = 0x00000002;
pub const CI_POLICY_NOVULN: u32 = 0x00000004;

/// CI system status flags.
pub const CI_NOLMS: u32 = 0x00000001; // No LMS is available

use core::sync::atomic::{AtomicU32, Ordering};

use crate::crypto::catalog::{
    self, AuthenticatedCatalog, Catalog, DigestAlgorithm, MemberKind, TrustPolicy,
};
pub use crate::crypto::hash::{Sha1, Sha256};
mod image_hash;
pub use image_hash::{compute_pe_hash, compute_pe_sha1, ImageHashError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogImageError {
    Image(ImageHashError),
    Catalog(catalog::Error),
}

pub fn verify_pe_signature_integrity(
    image: &[u8],
    signature: core::ops::Range<usize>,
) -> Result<(), CatalogImageError> {
    use CatalogImageError::{Catalog, Image};
    let bytes = image
        .get(signature)
        .ok_or(Image(ImageHashError::Certificate))?;
    let signature = catalog::PeSignature::parse(bytes).map_err(Catalog)?;
    match signature.algorithm() {
        DigestAlgorithm::Sha1 => {
            signature.verify_integrity(&compute_pe_sha1(image).map_err(Image)?)
        }
        DigestAlgorithm::Sha256 => {
            signature.verify_integrity(&compute_pe_hash(image).map_err(Image)?)
        }
        DigestAlgorithm::Sha384 => {
            let mut hash = crate::crypto::hash::Sha384::new();
            image_hash::hash_pe_content(image, |bytes| hash.update(bytes)).map_err(Image)?;
            signature.verify_integrity(&hash.finalize())
        }
        DigestAlgorithm::LegacyMd5 => Err(catalog::Error::UnsupportedAlgorithm),
    }
    .map_err(Catalog)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverPackageError {
    EmptyPackage,
    Catalog(catalog::Error),
    Inf(catalog::Error),
    Payload {
        index: usize,
        error: CatalogImageError,
    },
}

pub enum DriverPackagePayload<'a> {
    PeImage(&'a [u8]),
    RawFile(&'a [u8]),
}

/// Authenticate the selected INF and every file required by the installation plan.
/// The installer supplies the complete list, including files from resolved dependencies.
pub fn validate_driver_package(
    inf: &[u8],
    payloads: &[DriverPackagePayload<'_>],
    catalog_bytes: &[u8],
    policy: &TrustPolicy<'_>,
) -> Result<(), DriverPackageError> {
    if inf.is_empty() || payloads.is_empty() {
        return Err(DriverPackageError::EmptyPackage);
    }
    validate_driver_catalog_members(inf, payloads, catalog_bytes, policy)
}

pub(crate) fn validate_driver_catalog_members(
    inf: &[u8],
    payloads: &[DriverPackagePayload<'_>],
    catalog_bytes: &[u8],
    policy: &TrustPolicy<'_>,
) -> Result<(), DriverPackageError> {
    validate_catalog_members(inf, payloads, catalog_bytes, policy, MemberKind::RawFile)
}

/// The SP1 CBS catalog labels INF and resource file digests as Cabinet.
/// The caller has already bound the filenames to the original media bytes.
pub(crate) fn validate_cbs_driver_catalog_members(
    inf: &[u8],
    payloads: &[DriverPackagePayload<'_>],
    catalog_bytes: &[u8],
    policy: &TrustPolicy<'_>,
) -> Result<(), DriverPackageError> {
    validate_catalog_members(inf, payloads, catalog_bytes, policy, MemberKind::Cabinet)
}

fn validate_catalog_members(
    inf: &[u8],
    payloads: &[DriverPackagePayload<'_>],
    catalog_bytes: &[u8],
    policy: &TrustPolicy<'_>,
    raw_kind: MemberKind,
) -> Result<(), DriverPackageError> {
    let authenticated = Catalog::parse(catalog_bytes)
        .and_then(|catalog| catalog.authenticate(policy))
        .map_err(DriverPackageError::Catalog)?;
    validate_raw_file(inf, &authenticated, raw_kind).map_err(DriverPackageError::Inf)?;
    for (index, payload) in payloads.iter().enumerate() {
        match payload {
            DriverPackagePayload::PeImage(bytes) => {
                validate_catalog_member(bytes, &authenticated).map(|_| ())
            }
            DriverPackagePayload::RawFile(bytes) => {
                validate_raw_file(bytes, &authenticated, raw_kind).map_err(CatalogImageError::Catalog)
            }
        }
        .map_err(|error| DriverPackageError::Payload { index, error })?;
    }
    Ok(())
}

fn validate_raw_file(
    bytes: &[u8],
    catalog: &AuthenticatedCatalog<'_>,
    kind: MemberKind,
) -> Result<(), catalog::Error> {
    for algorithm in [DigestAlgorithm::Sha256, DigestAlgorithm::Sha1] {
        match catalog.require_member(kind, algorithm, &algorithm.hash(bytes)) {
            Ok(()) => return Ok(()),
            Err(catalog::Error::MemberNotFound) => (),
            Err(error) => return Err(error),
        }
    }
    Err(catalog::Error::MemberNotFound)
}

/// Evidence binds an authenticated catalog to a checked PE SIP digest.
/// This does not assert that the PE implements a compatible driver ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogImageEvidence {
    pub signer_sha256: [u8; 32],
    pub timestamp: Option<u64>,
    pub algorithm: DigestAlgorithm,
}

/// Verify catalog integrity/trust before authorizing any PE member. A catalog
/// containing the same raw file hash under another SIP kind cannot authorize
/// a PE image. No filename-based or embedded-root fallback is available.
pub fn validate_pe_image_with_catalog(
    image: &[u8],
    catalog_bytes: &[u8],
    policy: &TrustPolicy<'_>,
) -> Result<CatalogImageEvidence, CatalogImageError> {
    let catalog = Catalog::parse(catalog_bytes).map_err(CatalogImageError::Catalog)?;
    let authenticated = catalog
        .authenticate(policy)
        .map_err(CatalogImageError::Catalog)?;
    validate_catalog_member(image, &authenticated)
}

/// Reuse a previously authenticated, immutable catalog for multiple images.
/// SHA-1 is limited to historical SP1 member matching; MD5 members never
/// authorize PE images through this API, even under a legacy TSA policy.
pub fn validate_catalog_member(
    image: &[u8],
    catalog: &AuthenticatedCatalog<'_>,
) -> Result<CatalogImageEvidence, CatalogImageError> {
    let sha256 = compute_pe_hash(image).map_err(CatalogImageError::Image)?;
    let sha1 = compute_pe_sha1(image).map_err(CatalogImageError::Image)?;
    for (algorithm, digest) in [
        (DigestAlgorithm::Sha256, sha256.as_slice()),
        (DigestAlgorithm::Sha1, sha1.as_slice()),
    ] {
        match catalog.require_member(MemberKind::PeImage, algorithm, digest) {
            Ok(()) => {
                return Ok(CatalogImageEvidence {
                    signer_sha256: catalog.signer_sha256,
                    timestamp: catalog.timestamp,
                    algorithm,
                })
            }
            Err(catalog::Error::MemberNotFound) => (),
            Err(error) => return Err(CatalogImageError::Catalog(error)),
        }
    }
    Err(CatalogImageError::Catalog(catalog::Error::MemberNotFound))
}

static CI_POLICY: AtomicU32 = AtomicU32::new(0);

/// Standard SHA-256, shared with the kernel cryptography provider.
pub fn compute_sha256(data: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(data);
    hash.finalize()
}

const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xc000007b;
const STATUS_INVALID_IMAGE_HASH: u32 = 0xc0000428;

/// Verify PE content against an explicitly supplied trusted digest set.
/// The caller owns the trust decision for that set. This does not validate
/// PKCS#7, certificate chains, timestamps, revocation or catalog signatures.
pub fn validate_pe_image_with_hashes(image: &[u8], trusted: &[[u8; 32]]) -> u32 {
    let Ok(digest) = compute_pe_hash(image) else {
        return STATUS_INVALID_IMAGE_FORMAT;
    };
    if trusted.iter().any(|expected| expected == &digest) {
        0
    } else {
        STATUS_INVALID_IMAGE_HASH
    }
}

/// No images are implicitly trusted by the kernel CI provider.
pub fn validate_pe_image(image: &[u8]) -> u32 {
    validate_pe_image_with_hashes(image, &[])
}

/// Initialise the Code Integrity module.
pub fn init() {
    CI_POLICY.store(
        CI_POLICY_ENABLED | CI_POLICY_DRIVER_ENFORCEMENT,
        Ordering::Release,
    );
}

/// Query policy separately from validation; disabled enforcement is not
/// represented as a successful signature verification.
pub fn policy() -> u32 {
    CI_POLICY.load(Ordering::Acquire)
}

/// SeCiCheckImage rejects unknown or malformed images even before policy
/// initialization. Callers needing a trusted allowlist must supply one to
/// `validate_pe_image_with_hashes`; no uninitialized allow-all gate exists.
pub fn se_ci_check_image(image: &[u8]) -> u32 {
    validate_pe_image(image)
}

pub fn smoke_test() -> bool {
    compute_sha256(b"Hello, World!")
        == [
            0xdf, 0xfd, 0x60, 0x21, 0xbb, 0x2b, 0xd5, 0xb0, 0xaf, 0x67, 0x62, 0x90, 0x80, 0x9e,
            0xc3, 0xa5, 0x31, 0x91, 0xdd, 0x81, 0xc7, 0xf7, 0x0a, 0x4b, 0x28, 0x68, 0x8a, 0x36,
            0x21, 0x82, 0x98, 0x6f,
        ]
}
