#!/usr/bin/env python3
"""Bind native CI runtime and differential reports to the audited build."""

import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import zipfile

from build_source import worktree_source
from win7_tls import REFERENCE_METHOD, TLS_CASES, guest_observations, reference_hashes


PE_SPEC = importlib.util.spec_from_file_location(
    "native_pe", Path(__file__).with_name("verify-native-pe.py"))
NATIVE_PE = importlib.util.module_from_spec(PE_SPEC)
PE_SPEC.loader.exec_module(NATIVE_PE)
MACHINES = NATIVE_PE.MACHINES
FIXTURES = ("valid", "machine", "machine-i386", "missing", "overlap", "tls")
THREAD_CHECKS = ("basic information layout", "handle access and lifetime",
                 "unsupported operation fails closed", "process query access",
                 "token access and lifetime", "Kernel32 dynamic TLS and last error")
IMPORT_CHECKS = ("system information by name", "invalid user pointer rejected", "NtClose by ordinal",
                 "Kernel32 pseudo-handles", "Kernel32 finite Sleep", "private virtual memory lifecycle",
                 "process handle isolation")
VM_CHECKS = ("instruction validation", "instruction execution", "virtual memory capture")
IMPORT_REJECTIONS = {
    "missing": ("K:native-import: invalid or unresolved PE imports",),
    "overlap": ("K:native-import: dependency address range unavailable",
                "K:native-import: invalid or missing dependency relocations"),
    "tls": ("K:native-import: invalid native static TLS directory",),
}
FOREIGN_MACHINES = {"machine": "0x8664/0x20b", "machine-i386": "0x014c/0x10b"}
WIN7_CASES = {"ntoskrnl.exe!RtlCompareMemory": 544, "ntoskrnl.exe!RtlCompareMemoryUlong": 261,
              "ntoskrnl.exe!RtlComputeCrc32": 394, "ntoskrnl.exe!RtlCharToInteger": 112,
              "ntoskrnl.exe!RtlInitializeSid": 48, "ntoskrnl.exe!RtlLengthSid": 16,
              "ntoskrnl.exe!RtlSubAuthoritySid": 15, "ntoskrnl.exe!RtlCreateAcl": 96,
              "ntoskrnl.exe!RtlAddAccessAllowedAce": 1524,
              "ntoskrnl.exe!RtlCreateSecurityDescriptor": 32,
              "ntoskrnl.exe!RtlGetDaclSecurityDescriptor": 192,
              "ntoskrnl.exe!RtlSetDaclSecurityDescriptor": 324, "ntoskrnl.exe!strncmp": 183,
              "ntoskrnl.exe!RtlTimeToTimeFields": 156, "ntoskrnl.exe!RtlGUIDFromString": 518,
              "ntoskrnl.exe!RtlGetVersion": 16}
NOTEPAD_IMAGES = {
    "notepad64.exe": ("142e1d688ef0568370c37187fd9f2351d7ddeda574f8bfa9b0fa4ef42db85aa2",
                      "de593c27c5ffa17c3731e8c1e2a2ecbf01d7a5470d0bb4ed38c19ddf99b1483a"),
    "notepad32.exe": ("c4232ddd4d37b9c0884bd44d8476578c54d7f98d58945728e425736a6a07e102",
                      "0e3b0ec4db1219044fc89d844b4c3f267d3df26550ab3b79c28ec404bd6e701d"),
}
NOTEPAD_CHECKS = ("passed", "linked", "window_opened", "typing_visible_and_reversible",
                  "window_closed", "exit_status_zero")
NOTEPAD_SAVE_CHECKS = tuple(check for check in NOTEPAD_CHECKS if check != "typing_visible_and_reversible")
NOTEPAD_DOCUMENTS = {"notepad64.exe": b"ntcompatx64", "notepad32.exe": b"ntcompatx86"}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


WIN7_REFERENCE = read_json(Path(__file__).with_name("win7-api-reference.json"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_archive(reports, arch):
    path = reports / f"nt61-native-{arch}.zip"
    manifest = (reports / "native-pe.json").read_bytes().decode("utf-8")
    NATIVE_PE.audit_archive(path, manifest)
    with path.open("rb") as artifact:
        return hashlib.file_digest(artifact, "sha256").hexdigest()


def verify_win7_behavior(behavior, kernel):
    require(behavior.keys() == WIN7_CASES.keys() and all(
        behavior[probe]["candidate_sha256"] == kernel and not behavior[probe]["mismatches"]
        and behavior[probe]["reference_sha256"] == WIN7_REFERENCE["sha256"]["ntoskrnl.exe"]
        and behavior[probe]["cases"] == count for probe, count in WIN7_CASES.items()),
        "Win7 behavior comparison is incomplete or did not pass against the audited kernel")
    return sum(WIN7_CASES.values())


def verify_win7_tls(report, observations, fixture_sha256):
    require(report["reference"] == WIN7_REFERENCE["reference"] and report["method"] == REFERENCE_METHOD
            and report["sha256"] == reference_hashes(WIN7_REFERENCE)
            and report["candidate_fixture_sha256"] == fixture_sha256,
            "Win7 TLS comparison does not match the reference or guest fixture")
    cases = report["cases"]
    require(len(cases) == len(TLS_CASES) == len(observations) and all(
        case == {"operation": operation, "slot": slot, "reference": observed, "candidate": observed}
        for case, (operation, slot), observed in zip(cases, TLS_CASES, observations)),
        "Win7 TLS comparison is incomplete, differs from the guest log, or has regressions")
    return len(cases)


def verify_fixture_sources(report, directory, arch, source):
    scripts = Path(__file__).resolve().parent
    sources = scripts / "fixtures" / "native-services"
    for field, path in (("runner_sha256", scripts / "test-native-sync.py"),
                        ("fixture_source_sha256", sources / source),
                        ("fixture_thunk_sha256", sources / f"{arch}.S")):
        require(report[field] == hashlib.sha256(path.read_bytes()).hexdigest(),
                f"{directory.name} fixture evidence does not match {path.name}")
    image = (directory / "logonui.exe").read_bytes()
    require(report["fixture_sha256"] == hashlib.sha256(image).hexdigest(),
            f"{directory.name} fixture evidence does not match logonui.exe")
    machine, magic, flags, _ = NATIVE_PE.read_header(io.BytesIO(image))
    require((machine, magic) == (MACHINES[arch], 0x20b) and not flags & 0x2000,
            f"{directory.name} fixture is not a native {arch} PE32+ executable")


def verify_native_vm(reports, arch, kernel):
    directory = reports / "native-vm"
    report = read_json(directory / "result.json")
    require(report["passed"] and report["architecture"] == arch and report["cpus"] == 4
            and report["execution"] == "native-ring3-syscall" and report["vm_only"] and not report["sync_only"]
            and report["staged_kernel_sha256"] == kernel and report["checks"] == list(VM_CHECKS),
            "native VM checks did not pass against the audited kernel")
    verify_fixture_sources(report, directory, arch, "services.c")
    expected = ["[LOGONUI] enter ring3", *(f"[NATIVE-SERVICES] {check} passed" for check in VM_CHECKS),
                "[NATIVE-SERVICES] PASS"]
    serial = (directory / "serial.log").read_text(encoding="utf-8", errors="replace").splitlines()
    require([line for line in serial if line in expected] == expected,
            "native VM checks have incomplete or out-of-order Ring 3 evidence")
    return report["checks"]


def verify_import_outcome(fixture, mode):
    if mode == "valid":
        require(fixture["execution"] == "native-ring3-syscall"
                and fixture["checks"] == list(IMPORT_CHECKS), "native import checks are incomplete")
    elif mode in FOREIGN_MACHINES:
        diagnostic = fixture["staging_diagnostic"]
        require(fixture["execution"] == "staging-machine-rejection" and diagnostic
                and "ntdll.dll: expected PE machine/magic" in diagnostic
                and f"found {FOREIGN_MACHINES[mode]}" in diagnostic,
                f"{mode} did not demonstrate staging-time rejection")
    else:
        require(fixture["execution"] == "bootstrap-load-rejection"
                and fixture["loader_diagnostic"] in IMPORT_REJECTIONS[mode],
                f"{mode} did not demonstrate bootstrap loader rejection")


def verify_original_notepad(report, disk, checks=NOTEPAD_CHECKS, *, fixtures_injected=True):
    interaction = report["interaction"]
    boot = interaction["boot_image"]
    require(report["architecture"] == "x86_64" and report["passed"] is True
            and interaction["passed"] is True and boot["boot_chain_verified"] is True
            and boot["source_sha256"] == boot["base_sha256"] == disk
            and boot["boot_disk_sha256"] == report["disk_image_sha256"]
            and (report["disk_image_sha256"] != disk) == fixtures_injected,
            "original Notepad did not run successfully on a disposable copy of the audited disk")
    programs = interaction["original_programs"]
    require([program["image"] for program in programs] == list(NOTEPAD_IMAGES)
            and all((program["sha256"], program["zh_cn_mui_sha256"]) == NOTEPAD_IMAGES[program["image"]]
                    and all(program[check] is True for check in checks) for program in programs),
            "original Notepad did not verify both SP1 binaries and their interactive lifecycle")
    return list(NOTEPAD_IMAGES)


def verify_notepad_persistence(directory, disk):
    run = directory / "x86_64"
    save = read_json(run / "result.json")
    verify_original_notepad(save, disk, NOTEPAD_SAVE_CHECKS + ("typing_visible", "save_dialog_opened"))
    evidence = read_json(run / "notepad-persistence.json")
    require(all(evidence[check] is True for check in (
        "passed", "save_session_passed", "shutdown_observed", "reboot_session_passed"))
        and save["qemu_shutdown_returncode"] == 0
        and "[SESSION] shutting down" in (run / "serial.log").read_text(errors="replace"),
        "Notepad save, guest shutdown, and restart must all pass")
    with (run / "disk.img").open("rb") as image:
        saved_disk = hashlib.file_digest(image, "sha256").hexdigest()
    require(saved_disk == evidence["saved_disk_sha256"] != save["disk_image_sha256"],
            "the saved Notepad disk does not match the writeback evidence")
    require(evidence["files"].keys() == NOTEPAD_DOCUMENTS.keys(), "both Notepad documents are required")
    for program, expected in NOTEPAD_DOCUMENTS.items():
        filename = Path(program).with_suffix(".txt").name
        require(evidence["files"][program] == {"filename": filename, "passed": True,
                "size": len(expected), "sha256": hashlib.sha256(expected).hexdigest()}
                and (run / filename).read_bytes() == expected,
                f"Notepad's saved document differs from the typed text for {program}")
    reboot = read_json(directory / "reboot" / "x86_64" / "result.json")
    programs = verify_original_notepad(reboot, saved_disk, NOTEPAD_SAVE_CHECKS + ("saved_text_visible",),
                                      fixtures_injected=False)
    return {"programs": programs, "saved_disk_sha256": saved_disk}


def verify(reports, arch):
    manifest = read_json(reports / "native-pe.json")
    require(manifest["architecture"] == arch, "PE audit has the wrong architecture")
    disk = manifest["disk"]["sha256"]
    if arch == "mips64el":
        desktop = read_json(reports / "mips64el-desktop" / "result.json")
        imports = read_json(reports / "mips64el-imports" / "result.json")
        require(desktop["architecture"] == arch and desktop["cpus"] == 4 and desktop["format"] == "ntfs"
                and desktop["passed"] and desktop["disk_image_sha256"] == disk,
                "MIPS64EL four-CPU desktop did not pass against the PE-audited disk")
        require(imports["passed"] and imports["audited_disk_sha256"] == disk
                and imports["boot_disk_sha256"] != disk,
                "MIPS64EL native imports did not pass on a disposable copy of the PE-audited disk")
        return {"architecture": arch, "disk_sha256": disk, "native_counts": manifest["native_counts"],
                "boot_cpus": desktop["cpus"], "native_imports": imports["imports"]}
    boot = read_json(reports / "smp" / arch / "result.json")
    smp = read_json(reports / "smp" / arch / "smp-result.json")
    require(boot["disk_image_sha256"] == disk, "QEMU boot did not use the PE-audited disk")
    require(boot["architecture"] == smp["architecture"] == arch and boot["passed"] and smp["passed"]
            and boot["cpus"] == smp["requested"] == 4, "four-CPU desktop or scheduling check did not pass")

    system32 = "system/windows/system32/"
    packed = {record["path"].lower(): record["sha256"] for record in manifest["files"]}
    kernel = packed[system32 + "ntoskrnl.exe"]
    thread = read_json(reports / "native-thread" / "result.json")
    require(thread["passed"] and thread["architecture"] == arch and thread["cpus"] == 4
            and thread["execution"] == "native-ring3-syscall"
            and thread["staged_kernel_sha256"] == kernel
            and thread["staged_kernel32_sha256"] == packed[system32 + "kernel32.dll"]
            and thread["checks"] == list(THREAD_CHECKS),
            "native thread boundary checks did not pass against the audited kernel")
    verify_fixture_sources(thread, reports / "native-thread", arch, "thread_boundary.c")
    tls = guest_observations(reports / "native-thread" / "serial.log")
    summary = {"architecture": arch, "disk_sha256": disk, "native_counts": manifest["native_counts"],
               "kernel_sha256": kernel, "boot_cpus": boot["cpus"], "desktop_backend": boot["gpu"],
               "native_thread_checks": thread["checks"]}
    if arch == "x86_64":
        summary["native_vm_checks"] = verify_native_vm(reports, arch, kernel)
        summary["original_notepad"] = verify_notepad_persistence(reports / "original-notepad", disk)
        difference = read_json(reports / "win7-api.json")
        contracts = read_json(Path(__file__).with_name("win7-api-contracts.json"))
        require(difference["reference"] == WIN7_REFERENCE["reference"] and not difference["regressions"]
                and difference["modules"].keys() == contracts.keys(),
                "Win7 API comparison has the wrong reference, is incomplete, or has regressions")
        for module, result in difference["modules"].items():
            require(result["candidate_sha256"] == packed[system32 + module]
                    and result["reference_sha256"] == WIN7_REFERENCE["sha256"][module]
                    and result["checked_exports"] == sorted(contracts[module]),
                    f"Win7 export comparison for {module} does not match the audited build, reference, or contracts")
        summary["win7_export_contracts"] = sum(map(len, contracts.values()))
        summary["win7_behavior_cases"] = verify_win7_behavior(difference["behavior"], kernel)
        summary["win7_tls_cases"] = verify_win7_tls(read_json(reports / "win7-tls.json"), tls, thread["fixture_sha256"])
    else:
        for mode in FIXTURES:
            directory = reports / "native-imports" / mode
            fixture = read_json(directory / "result.json")
            require(fixture["passed"] and fixture["architecture"] == arch and fixture["cpus"] == 4
                    and fixture["staged_kernel_sha256"] == kernel,
                    f"{arch} {mode} fixture failed or does not match the audited kernel")
            require(fixture["staged_kernel32_sha256"] == packed[system32 + "kernel32.dll"],
                    f"{arch} {mode} fixture used an unexpected kernel32.dll")
            ntdll = packed[system32 + "ntdll.dll"]
            require(fixture["source_ntdll_sha256"] == ntdll,
                    f"{arch} {mode} fixture did not originate from the audited ntdll.dll")
            require((fixture["staged_ntdll_sha256"] == ntdll) == (mode in ("valid", "missing")),
                    f"{arch} {mode} fixture did not stage the intended ntdll.dll")
            verify_fixture_sources(fixture, directory, arch, "imports.c")
            verify_import_outcome(fixture, mode)
        summary["native_import_fixtures"] = list(FIXTURES)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path)
    parser.add_argument("arch", choices=MACHINES)
    args = parser.parse_args()
    try:
        summary_path = args.reports / "validated.json"
        summary_path.unlink(missing_ok=True)
        summary = verify(args.reports, args.arch)
        summary["native_archive_sha256"] = verify_archive(args.reports, args.arch)
        build_inputs = (args.reports / "build-inputs.json").read_bytes()
        summary["build_inputs_sha256"] = hashlib.sha256(build_inputs).hexdigest()
        source = json.loads(build_inputs)["source"]
        if "revision" in source:
            current = worktree_source(Path(__file__).resolve().parents[1])
            require(source.get("worktree_sha256") == current.get("worktree_sha256")
                    and source["revision"] == current.get("revision"),
                    "The Git worktree changed since build input preparation")
            summary["source_revision"] = source["revision"]
            summary["source_dirty"] = source["dirty"]
            summary["source_worktree_sha256"] = source["worktree_sha256"]
        result = json.dumps(summary, indent=2) + "\n"
        summary_path.write_text(result, encoding="utf-8")
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as failure:
        parser.exit(1, f"{failure}\n")
    print(result, end="")


if __name__ == "__main__":
    main()
