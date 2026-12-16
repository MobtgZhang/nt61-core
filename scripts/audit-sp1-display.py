#!/usr/bin/env python3
"""Read the pinned Windows 7 SP1 AMD64 display INF, registry, and PE contracts."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path

import pefile

from sp1_reference import ROOT, WIM, WIM_HASH


IMAGE = "4/Windows"
STORE = f"{IMAGE}/System32/DriverStore/FileRepository"
DISPLAY_CATALOG = (
    f"{IMAGE}/System32/catroot/{{F750E6C3-38EE-11D1-85E5-00C04FC295EE}}/"
    "Microsoft-Windows-Client-Drivers-Package~31bf3856ad364e35~amd64~~6.1.7601.17514.cat"
)
DISPLAY_CATALOG_SHA256 = "94d68407eeaa51dcc3bef9e6490774ba56e90e0dbea738858e3bc559670cda67"
# Folder, INF, model counts, service and KMD, native/WOW64 D3D9 and D3D10 UMDs.
PACKAGES = (
    ("display.inf_amd64_neutral_ea1c8215e52777a6", "display.inf", 3, 0,
     "vga", "vgapnp.sys", (), (), 0),
    ("igdlh.inf_amd64_neutral_54a12b57f547d08e", "igdlh.inf", 33, 0,
     "igfx", "igdkmd64.sys", ("igdumd64.dll", "igdumd32.dll"),
     ("igd10umd64.dll", "igd10umd32.dll"), 16),
    ("atiilhag.inf_amd64_neutral_0a660e899f5038a2", "atiilhag.inf", 276, 3,
     "atikmdag", "atikmdag.sys", ("atiumd64.dll", "atiumdag.dll"),
     ("atidxx64.dll", "atidxx32.dll"), 80),
    ("nv_lh.inf_amd64_neutral_bc69f20e3115af59", "nv_LH.inf", 188, 0,
     "nvlddmkm", "nvlddmkm.sys", ("nvd3dumx.dll", "nvd3dum.dll"),
     ("nvwgf2umx.dll", "nvwgf2um.dll"), 188),
)
RUNTIME = ("dwmapi.dll", "d3d10_1.dll", "d3d10_1core.dll", "dxgi.dll")
GRAPHICS = tuple(
    (f"{IMAGE}/System32/{name}", 0x8664)
    for name in (*RUNTIME, "dwm.exe", "dwmcore.dll", "uDWM.dll", "dwmredir.dll", "cdd.dll",
                 "uxsms.dll", "win32k.sys", "drivers/dxgkrnl.sys", "drivers/dxgmms1.sys",
                 "drivers/dxapi.sys", "drivers/ksecdd.sys", "drivers/videoprt.sys",
                 "drivers/watchdog.sys", "drivers/wmilib.sys")
) + tuple((f"{IMAGE}/SysWOW64/{name}", 0x014c) for name in RUNTIME)


def inspect_pe(root, member, machine):
    blob = (root / member).read_bytes()
    with pefile.PE(data=blob, fast_load=True) as image:
        if image.FILE_HEADER.Machine != machine:
            raise ValueError(f"unexpected PE machine: {member}")
        image.parse_data_directories(directories=[0, 1, 13])
        imports = {}
        for kind, directory in (("normal", "DIRECTORY_ENTRY_IMPORT"),
                                ("delay", "DIRECTORY_ENTRY_DELAY_IMPORT")):
            imports[kind] = {
                module.dll.decode("ascii").lower(): [
                    entry.name.decode("ascii") if entry.name else entry.ordinal
                    for entry in module.imports
                ]
                for module in getattr(image, directory, ())
            }
        exports = [
            {"ordinal": entry.ordinal, "name": entry.name.decode("ascii") if entry.name else None,
             "forwarder": entry.forwarder.decode("ascii") if entry.forwarder else None}
            for entry in getattr(getattr(image, "DIRECTORY_ENTRY_EXPORT", None), "symbols", ())
            if entry.address
        ]
    return {
        "sha256": hashlib.sha256(blob).hexdigest(),
        "machine": f"0x{machine:04x}",
        "imports": imports,
        "exports": exports,
        "has_dxgkrnl_device_name": r"\Device\DxgKrnl".encode("utf-16-le") in blob,
    }


def validate_graphics_chain(images):
    def require_import(consumer, provider, *symbols):
        actual = images[consumer]["imports"]["normal"].get(provider, ())
        if not set(symbols).issubset(actual):
            raise ValueError(f"missing import in {consumer} from {provider}: {set(symbols) - set(actual)}")

    native = f"{IMAGE}/System32"
    require_import(f"{native}/dwmcore.dll", "d3d10_1.dll", "D3D10CreateDevice1")
    require_import(f"{native}/dwmcore.dll", "dxgi.dll", "CreateDXGIFactory")
    require_import(f"{native}/dwmcore.dll", "gdi32.dll", "D3DKMTOpenAdapterFromGdiDisplayName",
                   "D3DKMTQueryAdapterInfo", "D3DKMTGetPresentHistory", "D3DKMTCloseAdapter")
    require_import(f"{native}/drivers/dxgmms1.sys", "dxgkrnl.sys", "DxgCoreInterface")
    for directory in (native, f"{IMAGE}/SysWOW64"):
        require_import(f"{directory}/d3d10_1.dll", "d3d10_1core.dll", "D3D10CoreCreateDevice1",
                       "D3D10CoreRegisterLayers")
        require_import(f"{directory}/d3d10_1core.dll", "dxgi.dll", "DXGID3D10CreateDevice",
                       "DXGID3D10CreateLayeredDevice", "DXGID3D10RegisterLayers")

    for folder, name, _, _, _, kmd, _, _, expected_d3d10 in PACKAGES:
        path = f"{STORE}/{folder}/{kmd}"
        if expected_d3d10:
            require_import(path, "ntoskrnl.exe", "IoGetDeviceObjectPointer",
                           "IoBuildDeviceIoControlRequest", "IofCallDriver")
            if not images[path]["has_dxgkrnl_device_name"]:
                raise ValueError(f"missing DxgKrnl device reference: {name}")
        else:
            require_import(path, "videoprt.sys", "VideoPortInitialize")


def compare_kernel_imports(system32, images):
    providers = {}
    for directory in (system32, system32 / "drivers"):
        for path in directory.iterdir():
            if path.is_file():
                providers.setdefault(path.name.lower(), []).append(path)

    exports = {}

    def provider_exports(module):
        if module not in exports:
            paths = providers.get(module, ())
            if len(paths) > 1:
                raise ValueError(f"ambiguous NT61 module name: {module}")
            if not paths:
                exports[module] = None
            else:
                image = inspect_pe(system32, paths[0].relative_to(system32), 0x8664)
                exports[module] = {
                    key: entry["forwarder"]
                    for entry in image["exports"]
                    for key in (entry["name"], entry["ordinal"])
                    if key is not None
                }
        return exports[module]

    comparisons = {}
    for member, image in images.items():
        filename = Path(member).name
        if not filename.lower().endswith(".sys"):
            continue
        comparison = {}
        for kind, modules in image["imports"].items():
            for module, symbols in modules.items():
                available = provider_exports(module)
                comparison[f"{kind}:{module}"] = {
                    "provider_present": available is not None,
                    "required": len(symbols),
                    "missing": [symbol for symbol in symbols if available is None or symbol not in available],
                    "forwarded": [{"symbol": symbol, "target": available[symbol]} for symbol in symbols
                                  if available and available.get(symbol) is not None],
                }
        comparisons[filename] = comparison
    return comparisons


def display_registry(selection):
    writes = []
    for op in selection["registry_plan"]["operations"]:
        action = op["action"]
        if not isinstance(action, dict) or "SetValue" not in action:
            continue
        value = action["SetValue"]
        if (op["scope"] != "DeviceSoftware" or op["root"] != "Relative" or op["subkey"]
                or value["name"].lower() not in
                {"installeddisplaydrivers", "usermodedrivername", "usermodedrivernamewow",
                 "usermodedriverguid", "featurescore"}):
            continue
        kind = value["value"]["kind"]
        raw = bytes(value["value"]["data"])
        data = raw.decode("utf-16-le").rstrip("\0") if kind in (1, 2, 7) else list(raw)
        if kind == 7:
            data = data.split("\0") if data else []
        writes.append({"name": value["name"], "mode": value["mode"], "view": op["view"],
                       "kind": kind, "section": op["section"], "line": op["line"], "data": data})
    return writes


def umd_values(writes):
    values = {}
    for write in writes:
        name = write["name"].lower()
        if name not in ("usermodedrivername", "usermodedrivernamewow"):
            continue
        if write["kind"] != 7 or write["view"] != "Native":
            raise ValueError(f"unexpected UMD registry value: {write}")
        names = [item.lower() for item in write["data"]]
        if write["mode"] == "Replace":
            values[name] = names
        elif write["mode"] == "AppendUnique":
            current = values.setdefault(name, [])
            for item in names:
                if item not in current:
                    current.append(item)
        else:
            raise ValueError(f"unexpected UMD registry write mode: {write}")
    return {"native": values.get("usermodedrivername", []),
            "wow64": values.get("usermodedrivernamewow", [])}


def validate_profile(name, section, profile, service_name, kmd, d3d9, d3d10):
    location = f"{name}/{section}"
    service = [item for item in profile["services"] if item["flags"] & 2]
    copies = profile["copy_files"]
    umds = profile["effective_umd_registry"]
    if name == "display.inf" and section == "LEGACY_UPGRADE":
        if (profile["services"] or copies or any(umds.values())
                or [model["ids"] for model in profile["models"]] != [["LEGACY_UPGRADE_ID"]]):
            raise ValueError(f"unexpected legacy upgrade branch: {location}")
        return False
    if (len(service) != 1 or service[0]["name"].lower() != service_name
            or service[0]["service_type"] != 1 or service[0]["start_type"] != 3
            or service[0]["binary"].lower() != f"%12%\\{kmd}"
            or service[0]["load_order_group"].lower() != "video"):
        raise ValueError(f"unexpected associated service: {location}")

    def require_copy(filename, directory, subdirectory):
        paths = {(item["directory_id"], item["subdirectory"].lower(),
                  item["destination"].lower()) for item in copies
                 if item["source"].lower() == filename}
        if paths != {(directory, subdirectory, filename)}:
            raise ValueError(f"unexpected CopyFiles destination for {filename}: {location}")

    require_copy(kmd, 12, "")
    if not d3d9:
        if any(umds.values()):
            raise ValueError(f"unexpected UMD for standard VGA: {location}")
        return False

    native, wow64 = umds["native"], umds["wow64"]
    uses_d3d10 = (native, wow64) == ([d3d9[0], d3d10[0]], [d3d9[1], d3d10[1]])
    if not uses_d3d10 and (native, wow64) != ([d3d9[0]], [d3d9[1]]):
        raise ValueError(f"unexpected effective UMD registration: {location}")
    for filename in native:
        require_copy(filename, 11, "")
    for filename in wow64:
        require_copy(filename, 10, "syswow64")
    return uses_d3d10


def inspect_inf(planner, root, folder, name, total, excluded, service_name, kmd,
                d3d9, d3d10, expected_d3d10):
    member = f"{STORE}/{folder}/{name}"
    source = root / member
    result = subprocess.run(
        [str(planner), "--inf", str(source), "--all-models", "--resolve-dependencies",
         "--resolve-registry"], check=True, stdout=subprocess.PIPE, timeout=90,
    )
    plan = json.loads(result.stdout)
    if (plan["version"]["class"].lower() != "display" or plan["available_models"] != total
            or len(plan.get("excluded_models", ())) != excluded
            or len(plan["selected"]) != total - excluded
            or plan["package_authenticated"] or plan["installation_executed"]):
        raise ValueError(f"unexpected planner results: {name}")
    profiles = {}
    for selection in plan["selected"]:
        install = selection["plan"]
        section = install["install_section"]
        binding = {
            "services": install["services"], "copy_files": install["copies"],
            "umd_registry": display_registry(selection),
            "feature_score": [p["fields"] for p in install["pending"]
                              if p["key"].lower() == "featurescore"],
        }
        profile = profiles.setdefault(section, {"models": [], **binding})
        if any(profile[key] != value for key, value in binding.items()):
            raise ValueError(f"inconsistent DDInstall profile: {name}/{section}")
        profile["models"].append(selection["model"])

    d3d10_models = 0
    for section, profile in profiles.items():
        profile["effective_umd_registry"] = umd_values(profile["umd_registry"])
        if validate_profile(name, section, profile, service_name, kmd, d3d9, d3d10):
            d3d10_models += len(profile["models"])
    if d3d10_models != expected_d3d10:
        raise ValueError(f"unexpected D3D10 UMD model count: {name}: {d3d10_models}")
    return {"member": member, "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "version": plan["version"], "available_models": total,
            "models_registering_d3d10_umd": d3d10_models, "ddinstall": profiles,
            "excluded_models": plan.get("excluded_models", [])}


def audit_catalog_members(root, probe, packages):
    catalog = root / DISPLAY_CATALOG
    digest = hashlib.sha256(catalog.read_bytes()).hexdigest()
    if digest != DISPLAY_CATALOG_SHA256:
        raise ValueError(f"unexpected display catalog SHA-256: {digest}")
    output = subprocess.check_output([probe, "members", catalog], text=True, timeout=30)
    lines = set(output.splitlines())
    if "OK integrity only; trust NOT_EVALUATED" not in lines:
        raise ValueError("catalog signature integrity missing")

    def member(path):
        contents = path.read_bytes()
        if path.suffix.lower() in {".dll", ".sys", ".exe"}:
            hashes = subprocess.check_output([probe, "hash", path], text=True, timeout=30)
            sha1 = re.fullmatch(r"Ok\(\[([0-9a-f, ]+)\]\)", hashes.splitlines()[0])
            if not sha1:
                raise ValueError(f"could not compute the PE SIP digest for {path.name}")
            kind = "PeImage"
            value = "".join(sha1[1].split(", "))
        else:
            # This CBS catalog uses the Cabinet SIP OID for ordinary INF and
            # resource bytes. Confirm the observed digest in that exact kind.
            kind = "Cabinet"
            value = hashlib.sha1(contents).hexdigest()
        if f"{kind} Sha1 {value}" not in lines:
            raise ValueError(f"{path.name} is missing from the original display catalog")
        return {"sha256": hashlib.sha256(contents).hexdigest(), "member_kind": kind,
                "member_sha1": value}

    files = {}
    for name, package in packages.items():
        inf = root / package["member"]
        if package["version"]["catalog"] is not None:
            raise ValueError(f"{name} declares an unexpected per-INF catalog")
        sources = {copy["source"].lower() for profile in package["ddinstall"].values()
                   for copy in profile["copy_files"]}
        by_name = {path.name.lower(): path for path in inf.parent.iterdir() if path.is_file()}
        missing = sources - by_name.keys()
        if missing:
            raise ValueError(f"{name} is missing CopyFiles sources: {sorted(missing)}")
        files[name] = {path.name: member(path)
                       for path in (inf, *(by_name[source] for source in sorted(sources)))}
    return {"sha256": digest, "member": DISPLAY_CATALOG, "signature_integrity_verified": True,
            "trust_policy_evaluated": False, "packages": files}


def match_pci_device(planner, root, packages, pci_argument):
    device = None
    matches = {}
    ranked = []
    for name, package in packages.items():
        result = subprocess.run(
            [str(planner), "--inf", str(root / package["member"]), *pci_argument],
            check=True, stdout=subprocess.PIPE, timeout=30,
        )
        report = json.loads(result.stdout)
        if device is not None and device != report["pci_match"]:
            raise ValueError(f"PCI device identity changed during the audit: {pci_argument[-1]}")
        device = report["pci_match"]
        version = package["version"]
        driver_date = datetime.strptime(version["driver_date"], "%m/%d/%Y").date()
        selected = []
        for selection in report.get("selected", []):
            section = selection["plan"]["install_section"]
            profile = package["ddinstall"][section]
            raw_score = profile["feature_score"]
            if len(raw_score) != 1 or len(raw_score[0]) != 1 or len(raw_score[0][0]) != 2:
                raise ValueError(f"expected one byte of FeatureScore: {name}/{section}")
            feature_score = int(raw_score[0][0], 16)
            identifier_score = selection["pci_identifier_score"]
            candidate = {
                "model": selection["model"],
                "install_section": section,
                "associated_services": [item["name"] for item in profile["services"]
                                        if item["flags"] & 2],
                "effective_umd_registry": profile["effective_umd_registry"],
                "feature_score": feature_score,
                "identifier_score": identifier_score,
            }
            selected.append(candidate)
            # This comparison is scoped to the four INF packages extracted
            # from the same WIM. There is no catalog-policy signing score here.
            rank = (feature_score, identifier_score, -driver_date.toordinal(),
                    tuple(-part for part in version["driver_version"]))
            ranked.append((rank, {"inf": name, **candidate}))
        matches[name] = {"candidates": selected, "excluded_models": report.get("excluded_models", [])}
    best = min((rank for rank, _ in ranked), default=None)
    return {**device, "packages": matches,
            "preferred_candidates": [candidate for rank, candidate in ranked if rank == best]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--planner", type=Path, default=ROOT / "target/debug/driver-package-plan",
                        help="built with cargo build -p nt61-tools --bin driver-package-plan")
    parser.add_argument("--nt61-system32", type=Path,
                        help="compare direct kernel imports against PE exports in this NT61 staging directory")
    parser.add_argument("--catalog-probe", type=Path,
                        help="verify original display catalog signatures and INF/CopyFiles membership "
                             "with the production CI host probe")
    pci = parser.add_mutually_exclusive_group()
    pci.add_argument("--pci-device", help="match a Linux host PCI device at DOMAIN:BUS:DEVICE.FUNCTION")
    pci.add_argument("--pci-identity", action="append",
                     help="match VENDOR:DEVICE:CLASS:REV[:SUBVENDOR:SUBDEVICE] in hex (repeatable)")
    args = parser.parse_args()
    try:
        seven = shutil.which("7z") or shutil.which("7zz")
        if seven is None:
            raise ValueError("7z or 7zz is required")
        with WIM.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != WIM_HASH:
                raise ValueError(f"WIM differs from the pinned SP1 installation media: {WIM}")
        members = dict(GRAPHICS)
        inf_members = []
        for folder, name, _, _, _, kmd, d3d9, d3d10, _ in PACKAGES:
            inf_members.append(f"{STORE}/{folder}/{name}")
            members[f"{STORE}/{folder}/{kmd}"] = 0x8664
            for umds in (d3d9, d3d10):
                for umd, machine in zip(umds, (0x8664, 0x014c)):
                    members[f"{STORE}/{folder}/{umd}"] = machine
        with tempfile.TemporaryDirectory(prefix="display-", dir=WIM.parent) as directory:
            root = Path(directory)
            display_inputs = inf_members
            if args.catalog_probe:
                display_inputs = [DISPLAY_CATALOG, *(f"{STORE}/{folder}/*" for folder, *_ in PACKAGES)]
            subprocess.run([seven, "x", "-y", f"-o{root}", str(WIM), *display_inputs, *members],
                           stdout=subprocess.DEVNULL, check=True, timeout=120)
            packages = {package[1].lower(): inspect_inf(args.planner.resolve(), root, *package)
                        for package in PACKAGES}
            images = {member: inspect_pe(root, member, machine) for member, machine in members.items()}
            validate_graphics_chain(images)
            for folder, _, _, _, _, _, d3d9, d3d10, _ in PACKAGES:
                for umds, required in ((d3d9, {"OpenAdapter"}),
                                       (d3d10, {"OpenAdapter10", "OpenAdapter10_2"})):
                    for umd in umds:
                        member = f"{STORE}/{folder}/{umd}"
                        exports = {export["name"] for export in images[member]["exports"]
                                   if not export["forwarder"]}
                        if not required <= exports:
                            raise ValueError(f"missing UMD entry point in {member}: {required - exports}")
            pci_arguments = [("--pci-identity", identity) for identity in args.pci_identity or ()]
            if args.pci_device:
                pci_arguments.append(("--pci-device", args.pci_device))
            pci_matches = [match_pci_device(args.planner.resolve(), root, packages, argument)
                           for argument in pci_arguments]
            catalog = (audit_catalog_members(root, args.catalog_probe.resolve(), packages)
                       if args.catalog_probe else None)
        report = {"wim_sha256": WIM_HASH, "wim_index": 4, "scope": "Static INF and PE inspection",
                  "packages": packages, "images": images}
        if len(pci_matches) == 1:
            report["pci_match"] = pci_matches[0]
        elif pci_matches:
            report["pci_matches"] = dict(zip((argument[1] for argument in pci_arguments), pci_matches))
        if catalog is not None:
            report["original_display_catalog"] = catalog
        if args.nt61_system32 is not None:
            report["nt61_kernel_imports"] = compare_kernel_imports(args.nt61_system32.resolve(), images)
        print(json.dumps(report, ensure_ascii=False, indent=2))
    except (OSError, ValueError, pefile.PEFormatError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
