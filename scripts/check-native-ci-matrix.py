#!/usr/bin/env python3
"""Require one clean, same-source native CI validation for every architecture."""

import argparse
import importlib.util
import json
from pathlib import Path


REPORT_SPEC = importlib.util.spec_from_file_location(
    "native_ci_reports", Path(__file__).with_name("check-native-ci-reports.py"))
REPORTS = importlib.util.module_from_spec(REPORT_SPEC)
REPORT_SPEC.loader.exec_module(REPORTS)
ARCHITECTURES = tuple(REPORTS.MACHINES)


def validate(root, expected_revision, run_id, run_attempt):
    reports = {}
    identities = set()
    for architecture in ARCHITECTURES:
        path = root / f"nt61-native-{architecture}-{run_attempt}" / "validated.json"
        report = REPORTS.read_json(path)
        if report.get("architecture") != architecture:
            raise ValueError(f"{path}: wrong architecture")
        if report.get("source_revision") != expected_revision:
            raise ValueError(f"{path}: source revision differs from this workflow run")
        if (report.get("run_id"), report.get("run_attempt")) != (run_id, run_attempt):
            raise ValueError(f"{path}: evidence is from another workflow run or attempt")
        if report.get("source_dirty") is not False:
            raise ValueError(f"{path}: source is not a clean checkout")
        for field in ("source_worktree_sha256", "build_inputs_sha256", "shared_inputs_sha256", "disk_sha256",
                      "native_archive_sha256"):
            value = report.get(field)
            if not isinstance(value, str) or len(value) != 64 or any(
                character not in "0123456789abcdef" for character in value
            ):
                raise ValueError(f"{path}: missing or invalid {field}")
        directory = path.parent
        if report["evidence_sha256"] != REPORTS.evidence_hashes(directory):
            raise ValueError(f"{path}: downloaded evidence differs from the verified reports")
        inputs_path = directory / "build-inputs.json"
        inputs = REPORTS.read_json(inputs_path)
        source = inputs["source"]
        if (REPORTS.file_sha256(inputs_path) != report["build_inputs_sha256"]
                or REPORTS.input_identity(inputs) != report["shared_inputs_sha256"]
                or source["revision"] != expected_revision or source["dirty"] is not False
                or source["worktree_sha256"] != report["source_worktree_sha256"]):
            raise ValueError(f"{path}: source or build inputs do not match validation")
        pe = REPORTS.read_json(directory / "native-pe.json")
        if pe["architecture"] != architecture or pe["disk"]["sha256"] != report["disk_sha256"]:
            raise ValueError(f"{path}: PE audit does not match the verified disk")
        if report["guest_checks"] != REPORTS.verify_guest_status(directory, architecture):
            raise ValueError(f"{path}: guest checks differ from the verified status")
        if report["guest_execution"] != REPORTS.verify_guest_provenance(directory, architecture, report["disk_sha256"]):
            raise ValueError(f"{path}: guest execution provenance differs from validation")
        identities.add((report["source_worktree_sha256"], report["shared_inputs_sha256"]))
        reports[architecture] = report
    if len(identities) != 1:
        raise ValueError("Architecture reports were not produced from identical source and SP1 inputs")
    return {
        "schema_version": 2,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "source_revision": expected_revision,
        "source_worktree_sha256": next(iter(identities))[0],
        "shared_inputs_sha256": next(iter(identities))[1],
        "architectures": {
            architecture: {
                "disk_sha256": report["disk_sha256"],
                "native_archive_sha256": report["native_archive_sha256"],
                "build_inputs_sha256": report["build_inputs_sha256"],
                "guest_checks": report["guest_checks"],
            }
            for architecture, report in reports.items()
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        args.output.unlink(missing_ok=True)
        manifest = validate(args.artifacts, args.revision, args.run_id, args.run_attempt)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    except (OSError, KeyError, TypeError, ValueError) as failure:
        parser.exit(1, f"{failure}\n")
    print(f"Validated five-architecture release matrix: {args.output}")


if __name__ == "__main__":
    main()
