#!/usr/bin/env python3
"""Require real AP scheduler entry and desktop/input on the selected architectures."""
import argparse
import importlib.util
import json
import pathlib
import re
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('desktop_boot', ROOT/'scripts/test-desktop-boot.py')
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)


def verify_serial(serial, cpus):
    enumerated = [int(v) for v in re.findall(r'\[SMP\] enumerated=(\d+)', serial)]
    online = sorted(set(int(v) for v in re.findall(r'\[SMP\] online cpu=(\d+)', serial)))
    idle_counts = [int(v) for v in re.findall(r'\[SMP\] scheduler_ap_count=(\d+)', serial)]
    expected_application_processors = list(range(1, cpus))
    if idle_counts:
        idle = expected_application_processors if idle_counts == [cpus - 1] else []
    else:
        idle = sorted({int(value, 16) for value in re.findall(
            r'\[SCHED\] AP idle enter cpu=(?:0x)?([0-9a-fA-F]+)\s', serial)} - {0})
    counts = [int(v) for v in re.findall(r'\[SMP\] cpu_count=(\d+)', serial)]
    result = dict(requested=cpus, enumerated=enumerated, online_application_processors=online,
                  scheduled_application_processors=idle,
                  reported_online=counts)
    result['passed'] = (enumerated == [cpus] and online == idle == expected_application_processors
                        and idle_counts in ([], [cpus - 1]) and counts == [cpus])
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('architectures', nargs='+', choices=boot.ARCHES)
    parser.add_argument('--images-dir',type=pathlib.Path,help='Override the images directory for a single architecture')
    parser.add_argument('--cpus',type=int,default=4)
    parser.add_argument('--memory-gib',type=int,choices=(4,8),default=8)
    parser.add_argument('--gpu', choices=('virtio', 'ramfb'), help='Override the architecture-specific display backend')
    parser.add_argument('--timeout',type=float,default=180)
    parser.add_argument('--output',type=pathlib.Path,default=ROOT/'build'/'smp-validation'/time.strftime('%Y%m%d-%H%M%S'))
    options=parser.parse_args()
    if not 1 <= options.cpus <= 64: parser.error('cpus must be 1..64')
    if options.images_dir and len(options.architectures) != 1:
        parser.error('--images-dir requires a single architecture')
    options.format='ntfs';options.launcher='qemu';options.input_rounds=1
    gpu_override = options.gpu
    results=[]
    for arch in options.architectures:
        options.gpu = gpu_override or ('virtio' if arch == 'x86_64' else 'ramfb')
        desktop=boot.run(arch,options)
        out=options.output/arch
        result=verify_serial((out/'serial.log').read_text(errors='replace'),options.cpus)
        result.update(architecture=arch,desktop_passed=desktop)
        result['passed'] = result['passed'] and desktop
        (out/'smp-result.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result),flush=True);results.append(result)
    return 0 if all(r['passed'] for r in results) else 1

if __name__=='__main__':raise SystemExit(main())
