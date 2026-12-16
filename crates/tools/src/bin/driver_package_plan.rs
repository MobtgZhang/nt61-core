//! INF inspection and optional NEW offline registry fragment export.
use clap::Parser;
use nt61_driver_package::registry_apply::{RegistryBinding, RegistryImage};
use nt61_driver_package::{
    Architecture, DependencyPlan, Error, Inf, InfSet, InstallPlan, Model, PciIdentity, RegistryPlan,
    Target, Version,
};
use serde::{Deserialize, Serialize};
use std::{io::Read, path::PathBuf};

#[derive(Parser)]
#[command(
    about = "Inspect Windows 7 SP1 INF dependencies; does not install or authenticate a driver"
)]
struct Args {
    #[arg(long)]
    inf: PathBuf,
    #[arg(long, value_parser = ["amd64", "x86"], default_value = "amd64")]
    arch: String,
    #[arg(long = "hardware-id", action = clap::ArgAction::Append, conflicts_with = "all_models")]
    hardware_ids: Vec<String>,
    /// Match the Linux host PCI device at DOMAIN:BUS:DEVICE.FUNCTION using sysfs.
    #[arg(long, conflicts_with_all = ["hardware_ids", "all_models", "pci_identity"])]
    pci_device: Option<String>,
    /// Match an offline PCI identity: VENDOR:DEVICE:CLASS:REV[:SUBVENDOR:SUBDEVICE] in hex.
    #[arg(long, value_parser = parse_pci_identity, conflicts_with_all = ["hardware_ids", "all_models"])]
    pci_identity: Option<PciIdentity>,
    #[arg(long)]
    all_models: bool,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=3))]
    product_type: u32,
    #[arg(long, default_value_t = 0)]
    suite_mask: u32,
    /// Resolve explicit Include/Needs edges using only the supplied documents.
    #[arg(long)]
    resolve_dependencies: bool,
    /// Expand supported AddReg/DelReg lists with typed data and HKR scopes.
    #[arg(long, requires = "resolve_dependencies")]
    resolve_registry: bool,
    #[arg(long = "include-inf", action = clap::ArgAction::Append, requires = "resolve_dependencies")]
    include_infs: Vec<PathBuf>,
    /// Write a new supplemental REGF fragment, never replace an existing hive.
    #[arg(long, requires_all = ["resolve_registry", "registry_bindings"], conflicts_with = "all_models")]
    export_registry_hive: Option<PathBuf>,
    /// JSON with explicit root/view/HKR bindings and DIRID directory mappings.
    #[arg(long, requires = "export_registry_hive")]
    registry_bindings: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingConfig {
    bindings: Vec<RegistryBinding>,
    directories: Vec<Directory>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    id: u32,
    path: String,
}

#[derive(Serialize)]
struct HiveExport {
    path: PathBuf,
    bytes: usize,
    keys: usize,
    values: usize,
    changed_operations: usize,
    unchanged_operations: usize,
    complete_installation: bool,
}

#[derive(Serialize)]
struct Selection {
    model: Model,
    plan: InstallPlan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pci_identifier_score: Option<u16>,
    dependency_plan: Option<DependencyPlan>,
    registry_plan: Option<RegistryPlan>,
}

#[derive(Serialize)]
struct Report {
    schema: u32,
    inf_path: PathBuf,
    include_paths: Vec<PathBuf>,
    target: Target,
    version: Version,
    available_models: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pci_match: Option<PciMatch>,
    selected: Vec<Selection>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    excluded_models: Vec<Model>,
    package_authenticated: bool,
    installation_executed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    registry_hive_export: Option<HiveExport>,
    limitations: &'static [&'static str],
}

#[derive(Serialize)]
struct PciMatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    device_ids: Vec<String>,
    #[serde(skip)]
    identity: PciIdentity,
}

fn parse_pci_identity(value: &str) -> Result<PciIdentity, String> {
    fn hex(value: &str, width: usize) -> Result<u32, String> {
        if value.len() == width && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return u32::from_str_radix(value, 16).map_err(|error| error.to_string());
        }
        Err(format!("expected {width} hexadecimal digits, got {value:?}"))
    }

    let fields: Vec<_> = value.split(':').collect();
    let [vendor, device, class, revision, subsystem @ ..] = fields.as_slice() else {
        return Err("PCI identity needs vendor, device, class and revision".into());
    };
    let subsystem = match subsystem {
        [] => None,
        [vendor, device] => Some((hex(vendor, 4)? as u16, hex(device, 4)? as u16)),
        _ => return Err("PCI subsystem needs both vendor and device".into()),
    };
    Ok(PciIdentity {
        vendor: hex(vendor, 4)? as u16,
        device: hex(device, 4)? as u16,
        class: hex(class, 6)?,
        revision: hex(revision, 2)? as u8,
        subsystem,
    })
}

impl PciMatch {
    fn new(identity: PciIdentity, address: Option<String>) -> Self {
        Self { address, device_ids: identity.match_ids(), identity }
    }
}

fn read_pci_match(address: String) -> Result<PciMatch, String> {
    let valid = address.len() == 12
        && address.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b':',
            10 => byte == b'.',
            11 => matches!(byte, b'0'..=b'7'),
            _ => byte.is_ascii_hexdigit(),
        });
    if !valid {
        return Err("PCI address must have the form DOMAIN:BUS:DEVICE.FUNCTION".into());
    }
    let address = address.to_ascii_lowercase();
    let directory = std::path::Path::new("/sys/bus/pci/devices").join(&address);
    let read = |attribute: &str, maximum: u32| {
        let path = directory.join(attribute);
        let value = std::fs::read_to_string(&path)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        value.trim().strip_prefix("0x")
            .and_then(|value| u32::from_str_radix(value, 16).ok())
            .filter(|&value| value <= maximum)
            .ok_or_else(|| format!("invalid hexadecimal value in {}", path.display()))
    };
    let identity = PciIdentity {
        vendor: read("vendor", 0xffff)? as u16,
        device: read("device", 0xffff)? as u16,
        subsystem: Some((
            read("subsystem_vendor", 0xffff)? as u16,
            read("subsystem_device", 0xffff)? as u16,
        )),
        revision: read("revision", 0xff)? as u8,
        class: read("class", 0xff_ffff)?,
    };
    Ok(PciMatch::new(identity, Some(address)))
}

fn read_inf(path: &std::path::Path) -> Result<Inf, String> {
    // Bound the read itself; do not allocate an unbounded file before parsing.
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| format!("open INF: {e}"))?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read INF: {e}"))?;
    Inf::parse(&bytes).map_err(|e| format!("parse INF {}: {e:?}", path.display()))
}

fn inspect(args: Args) -> Result<Report, String> {
    if args.include_infs.len() > 63 {
        return Err("too many included INFs".into());
    }
    let inf = read_inf(&args.inf)?;
    let mut included = Vec::new();
    for path in &args.include_infs {
        included.push(read_inf(path)?);
    }
    let name = |path: &std::path::Path| {
        path.file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .ok_or_else(|| "INF needs a Unicode filename".to_owned())
    };
    let root_name = name(&args.inf)?;
    let include_names = args
        .include_infs
        .iter()
        .map(|p| name(p))
        .collect::<Result<Vec<_>, _>>()?;
    let mut documents = vec![(root_name.as_str(), &inf)];
    documents.extend(
        include_names
            .iter()
            .zip(&included)
            .map(|(n, i)| (n.as_str(), i)),
    );
    let set = InfSet::new(&documents).map_err(|e| format!("INF namespace: {e:?}"))?;
    let target = Target {
        architecture: if args.arch == "amd64" {
            Architecture::Amd64
        } else {
            Architecture::X86
        },
        product_type: args.product_type,
        suite_mask: args.suite_mask,
    };
    let version = inf
        .version(target)
        .map_err(|e| format!("INF Version: {e:?}"))?;
    let available = inf
        .models(target)
        .map_err(|e| format!("INF Models: {e:?}"))?;
    let pci_match = args.pci_device.map(read_pci_match).transpose()?
        .or_else(|| args.pci_identity.map(|identity| PciMatch::new(identity, None)));
    let device_ids = pci_match.as_ref().map_or(&args.hardware_ids, |pci| &pci.device_ids);
    let ids: Vec<_> = device_ids.iter().map(String::as_str).collect();
    let models = if args.all_models {
        available.clone()
    } else {
        inf.matching_models(target, &ids)
            .map_err(|e| format!("device matching: {e:?}"))?
    };
    if pci_match.is_none() && !ids.is_empty() && models.is_empty() {
        return Err("no matching INF model".into());
    }
    let mut selected = Vec::new();
    let mut excluded_models = Vec::new();
    for model in models {
        let model_ids: Vec<_> = model.ids.iter().map(String::as_str).collect();
        let ids = if args.all_models { &model_ids } else { &ids };
        let plan = match inf.plan(&model, target, ids) {
            Ok(plan) => plan,
            Err(Error::Excluded) if args.all_models || pci_match.is_some() => {
                excluded_models.push(model);
                continue;
            }
            Err(e) => return Err(format!("DDInstall {}: {e:?}", model.install_section)),
        };
        let dependency_plan = if args.resolve_dependencies {
            Some(
                set.resolve(&root_name, &model, target, ids)
                    .map_err(|e| format!("dependencies {}: {e:?}", model.install_section))?,
            )
        } else {
            None
        };
        let registry_plan = if args.resolve_registry {
            Some(
                set.resolve_registry(&root_name, &model, target, ids)
                    .map_err(|e| format!("registry {}: {e:?}", model.install_section))?,
            )
        } else {
            None
        };
        let pci_identifier_score = pci_match.as_ref()
            .and_then(|pci| pci.identity.identifier_score(&model));
        selected.push(Selection {
            model,
            plan,
            pci_identifier_score,
            dependency_plan,
            registry_plan,
        });
    }
    let registry_hive_export = if let Some(path) = args.export_registry_hive {
        if selected.len() != 1 {
            return Err("registry export requires exactly one selected model".into());
        }
        let config_path = args.registry_bindings.ok_or("missing registry bindings")?;
        let mut bytes = Vec::new();
        std::fs::File::open(config_path)
            .map_err(|e| format!("open bindings: {e}"))?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read bindings: {e}"))?;
        if bytes.len() > 1024 * 1024 {
            return Err("bindings exceed 1 MiB".into());
        }
        let config: BindingConfig =
            serde_json::from_slice(&bytes).map_err(|e| format!("parse bindings: {e}"))?;
        let directories: Vec<_> = config
            .directories
            .iter()
            .map(|d| (d.id, d.path.as_str()))
            .collect();
        let plan = selected[0]
            .registry_plan
            .as_ref()
            .ok_or("registry plan required")?;
        let mut image = RegistryImage::default();
        let summary = image
            .apply(plan, &config.bindings, &directories)
            .map_err(|e| format!("apply offline registry: {e:?}"))?;
        let bytes = nt61_tools::registry_hive::write_registry_hive(&image, &path)
            .map_err(|e| format!("export offline hive: {e}"))?;
        Some(HiveExport {
            path,
            bytes,
            keys: image.keys().count(),
            values: image.keys().map(|(_, v)| v.len()).sum(),
            changed_operations: summary.changed,
            unchanged_operations: summary.unchanged,
            complete_installation: false,
        })
    } else {
        None
    };
    Ok(Report {
        schema: 4, inf_path: args.inf, include_paths: args.include_infs, target, version, available_models: available.len(), pci_match, selected, excluded_models,
        package_authenticated: false, installation_executed: false,
        registry_hive_export,
        limitations: &[
            "Partial INF resolver; pending directives require implementation before installation.",
            "Missing CatalogFile in an in-box INF is unresolved trust, not permission to install unsigned.",
            "Include/Needs graph resolution is optional and descriptive; no SetupAPI execution order is claimed.",
            "PCI identifier scores do not include signature, FeatureScore or DriverVer ranking.",
            "No source media resolution, live registry mutation or installation rollback.",
            "Optional registry plan is supplemental; AddReg/DelReg and AddInterface remain pending in the dependency plan. No SDDL validation or runtime interface creation; omitted data and DIRIDs remain explicit.",
            "No INF/CAT membership, signature-policy decision, driver image loading or WDM execution.",
            "--all-models inspects each model separately; actual device selection must supply all hardware/compatible IDs.",
            "Optional REGF export starts from an empty image with explicit bindings; it cannot modify an existing hive, preserve its ACLs or represent a complete installation. Unsupported security, interfaces, omitted data or names fail the whole export.",
        ],
    })
}

fn main() {
    match inspect(Args::parse()) {
        Ok(report) => {
            if let Err(error) = serde_json::to_writer_pretty(std::io::stdout().lock(), &report) {
                eprintln!("write report: {error}");
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
