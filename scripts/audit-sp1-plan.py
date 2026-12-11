#!/usr/bin/env python3
"""Map every planned file to original evidence, delivery and source candidates.

Also reports direct import coverage of five original SP1 workload candidates.
Finding a Rust file or an export never marks a task implemented or verified.
"""
from __future__ import annotations

from collections import Counter
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_DRIVERS = {"acpi.sys", "classpnp.sys", "disk.sys", "intelppm.sys", "msahci.sys",
                   "mssmbios.sys", "partmgr.sys", "pci.sys", "vga.sys", "vgapnp.sys",
                   "videoprt.sys", "volmgr.sys"}
PLACEHOLDERS = {"ole32.dll", "oleaut32.dll", "uxtheme.dll", "dwmapi.dll", "shell32.dll", "bootvid.dll"}


def workload_coverage(baseline, runtime, x64):
    arch = "x64" if x64 else "x86"
    originals = baseline["images"][arch]
    modules = runtime["hosts"]["x86_64"][arch]["modules"]
    manifest_path = ROOT / modules["ntdll.dll"]["path"]
    manifest_path = manifest_path.with_name("nt61-runtime-exports.json")
    manifest_bytes = manifest_path.read_bytes()
    if hashlib.sha256(manifest_bytes).hexdigest() != runtime["hosts"]["x86_64"][arch]["manifest_sha256"]:
        raise ValueError(f"runtime manifest changed since artifact audit: {manifest_path}")
    manifest = json.loads(manifest_bytes)
    support = {(e["dll"], e["name"]): e for e in manifest["exports"] + manifest["forwarders"]}
    for contract in manifest["contracts"]:
        support.update({(contract["dll"], e["name"]): e for e in contract["forwarders"]})

    def resolve(dll, symbol, seen=()):
        if dll not in modules:
            return {"status": "module_absent_from_guest_runtime"}
        if isinstance(symbol, int):
            symbol = next((n for n, e in modules[dll]["exports"].items() if e["ordinal"] == symbol), None)
        if symbol not in modules[dll]["exports"]:
            return {"status": "symbol_absent_from_guest_runtime"}
        key = dll, symbol
        if key in seen or len(seen) > 32:
            raise ValueError(f"cyclic import target {key}")
        target = modules[dll]["exports"][symbol]["target"]
        if target:
            host, name = target.rsplit(".", 1)
            return resolve(host.lower().removesuffix(".dll") + ".dll", name, (*seen, key))
        metadata = support.get(key)
        return {"status": metadata["support"] if metadata else "native_service_not_behaviorally_verified",
                "resolved_to": f"{dll}!{symbol}", "scope": metadata["scope"] if metadata else None}

    result = {}
    for name in baseline["candidate_workloads"]:
        original = originals.get(name)
        if original is None:
            result[name] = {"status": "not_present_for_this_bitness_in_selected_image"}
            continue
        imports = []
        for kind in ("imports", "delay_imports"):
            for module in original[kind]:
                for symbol in module["symbols"]:
                    imports.append({"kind": kind, "dll": module["dll"].lower(), "symbol": symbol,
                                    **resolve(module["dll"].lower(), symbol)})
        # Original module-level closure is reference data; unresolved modules
        # remain explicit. Runtime API use, dynamic loads and INF/SCM state
        # cannot be inferred from these tables.
        graph, pending, unknown = {}, [name], set()
        while pending:
            module = pending.pop()
            if module in graph or module in unknown:
                continue
            record = originals.get(module)
            if record is None:
                unknown.add(module)
                continue
            dependencies = {i["dll"].lower() for k in ("imports", "delay_imports") for i in record[k]}
            forward_hosts = {e["forwarder"].rsplit(".", 1)[0].lower().removesuffix(".dll") + ".dll"
                             for e in record["exports"] if e["forwarder"]}
            schema = baseline["images"]["x64"]["apisetschema.dll"]["contracts"].get(module, [])
            schema_hosts = {e["host"] for e in schema}
            graph[module] = {"imports_and_delay_imports": sorted(dependencies),
                             "forwarder_hosts": sorted(forward_hosts), "schema_hosts": sorted(schema_hosts)}
            pending.extend(dependencies | forward_hosts | schema_hosts)
        result[name] = {"original_path": original["path"], "original_sha256": original["sha256"],
                        "direct_import_status_counts": dict(Counter(i["status"] for i in imports)),
                        "direct_imports": imports, "original_module_graph": graph,
                        "original_modules_outside_captured_reference": sorted(unknown),
                        "execution_verified": False}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-artifacts", type=Path, default=ROOT / "reports/sp1-runtime-artifacts.json")
    parser.add_argument("--output", type=Path, default=ROOT / "reports/sp1-plan-status.json")
    args = parser.parse_args()
    baseline = json.loads((ROOT / "reports/sp1-foundation-reference.json").read_text())
    runtime = json.loads(args.runtime_artifacts.read_text())
    if runtime["original_iso_sha256"] != baseline["iso"]["sha256"]:
        raise ValueError("runtime artifact audit uses a different original ISO")
    plan = (ROOT / "reports/issues-files.md").read_text()
    source_paths = subprocess.run(["rg", "--files", "crates"], cwd=ROOT, check=True,
                                  capture_output=True, text=True).stdout.splitlines()
    source_paths = [p for p in source_paths if p.endswith(".rs")]
    files, nonfile_tasks = {}, []
    section = ""
    for line_number, line in enumerate(plan.splitlines(), 1):
        if line.startswith("##"):
            section = line.lstrip("# ")
        check = re.match(r"^- \[([ x])\] (.+)", line)
        if not check:
            continue
        filename = re.match(r"`([^`]+\.(?:dll|sys|cat))`", check[2], re.I)
        if not filename:
            nonfile_tasks.append({"line": line_number, "section": section,
                                  "checked_in_plan": check[1] == "x", "task": check[2]})
            continue
        name = filename[1].lower()
        stem = Path(name).stem
        sources = [p for p in source_paths if stem in {x.lower() for x in Path(p).parts}
                   or Path(p).stem.lower() == stem]
        original_records = [{"selection_group": a, **{k: r[k] for k in
                            ("path", "sha256", "size", "machine", "file_version") if k in r}}
                            for a, modules in baseline["images"].items()
                            for n, r in modules.items() if n == name]
        previous = [r for r in baseline["current_artifacts"] if Path(r["path"]).name.lower() == name]
        delivered = {a: {k: r[k] for k in ("path", "sha256", "size", "machine", "delivered_named_exports", "support_counts")}
                     for a, payload in runtime["hosts"]["x86_64"].items()
                     for n, r in payload["modules"].items() if n == name}
        if delivered:
            state = "independent_guest_module_partial_implementation"
        elif name in PRIVATE_DRIVERS:
            state = "private_boot_payload_without_standard_wdm_contract"
        elif name in PLACEHOLDERS:
            state = "existing_placeholder_or_resource_requires_real_implementation"
        elif previous:
            state = "existing_artifact_requires_abi_and_behavior_review"
        elif name.endswith(".cat"):
            state = "catalog_not_delivered_offline_signature_crl_verifier_partial"
        elif sources:
            state = "delivery_missing_internal_source_candidates_unverified"
        else:
            state = "delivery_missing_source_location_requires_review"
        files[name] = {"plan_line": line_number, "section": section,
                       "checked_in_plan": check[1] == "x", "state": state,
                       "original_locations": baseline["locations"].get(name, []),
                       "original_records": original_records, "previous_artifacts": previous,
                       "new_guest_artifacts": delivered, "source_candidates": sources,
                       "complete_sp1_compatibility_verified": False}
    result = {"schema": 1, "iso_sha256": baseline["iso"]["sha256"],
              "file_task_count": len(files), "file_tasks": files, "nonfile_tasks": nonfile_tasks,
              "candidate_workloads": {a: workload_coverage(baseline, runtime, a == "x64") for a in ("x64", "x86")},
              "limitations": "Source candidates are filename/path matches, not implementation or ABI evidence. Workload coverage checks direct imports only against the isolated new guest package; native placeholders are not treated as working libraries. The original module graph is a conservative superset including all exports' forwarder hosts and delayed modules. Dynamic imports, registry/service dependencies, INF/CAT membership, assembly activation and real original-application execution remain unverified. Printing is outside the plan scope, but original Notepad still imports winspool.drv. No full module is marked SP1-complete."}
    result["supporting_progress"] = {
        "offline_catalog_crl_production_module": "crates/crypto/src/crypto/catalog/mod.rs",
        "catalog_pe_member_ci_api": "crates/drivers/src/drivers/ci/mod.rs",
        "reference_catalog_evidence": "reports/sp1-catalog-verification.json",
        "selected_system_evidence": "reports/sp1-system-verification.json",
        "original_inf_dependency_evidence": "reports/sp1-package-verification.json",
        "shared_inf_dependency_module": "crates/driver-package/src/lib.rs",
        "scoped_registry_interface_plan_module": "crates/driver-package/src/registry.rs",
        "atomic_offline_registry_module": "crates/driver-package/src/registry_apply.rs",
        "verified_new_regf_export_module": "crates/tools/src/registry_hive.rs",
        "original_registry_evidence": "reports/sp1-registry-verification.json",
        "registry_bcd_selected_system_evidence": "reports/sp1-registry-system-verification.json",
        "firefox_application_evidence": "reports/firefox-sp1-20261118.md",
        "sp1_runonce_reference": "reports/sp1-runonce-reference.json",
        "firefox_installation_verified": False,
        "guest_driver_installer_verified": False,
        "installation_loader_integration_verified": False,
        "original_windows_trust_revocation_verified": False,
        "full_file_tasks_completed": 0,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(f"Recorded {len(files)} planned files, {len(nonfile_tasks)} nonfile tasks and five workload candidates")


if __name__ == "__main__":
    main()
