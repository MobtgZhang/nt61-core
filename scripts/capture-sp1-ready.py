#!/usr/bin/env python3
"""Run the isolated SP1 collector after first-start device installation.

Retain the earlier controller for historical provenance. The base collector remains unchanged. Record this controller
as well: it waits for device installation and slows UI key input on busy hosts.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    spec = importlib.util.spec_from_file_location('sp1_collector', ROOT/'scripts/capture-sp1-memory.py')
    collector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(collector)
    original_loader = collector.importlib.util.module_from_spec

    def load(spec):
        module = original_loader(spec)
        if spec.name != 'desktop_boot':
            return module
        original_exec = spec.loader.exec_module
        def execute(module):
            original_exec(module)
            original_qmp = module.Qmp
            class StableQmp(original_qmp):
                def call(self, command, **args):
                    if command == 'screendump' and Path(args.get('filename', '')).name == 'boot.ppm':
                        time.sleep(100)
                        super().call('human-monitor-command', **{'command-line': 'sendkey esc 80'})
                        time.sleep(1)
                    if command == 'human-monitor-command' and args.get('command-line', '').startswith('sendkey '):
                        args['command-line'] = args['command-line'].removesuffix(' 40') + ' 80'
                        time.sleep(.30)
                    result = super().call(command, **args)
                    if command == 'human-monitor-command' and args.get('command-line', '').startswith('sendkey meta_l-r '):
                        time.sleep(8)
                    return result
            module.Qmp = StableQmp
        spec.loader.exec_module = execute
        return module

    collector.importlib.util.module_from_spec = load
    collector.main()
    out = Path(sys.argv[sys.argv.index('--output')+1])
    path = out/'provenance.json'
    provenance = json.loads(path.read_text())
    provenance['controller_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    provenance['controller'] = 'scripts/capture-sp1-ready.py'
    path.write_text(json.dumps(provenance, indent=2)+'\n')


if __name__ == '__main__':
    main()
