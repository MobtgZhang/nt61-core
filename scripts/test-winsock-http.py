#!/usr/bin/env python3
"""Require both PE ABIs to read a real HTTP response on the project image."""
import argparse
import http.server
import json
import os
import pathlib
import secrets
import subprocess
import sys
import threading


ROOT = pathlib.Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=pathlib.Path)
    parser.add_argument('--staging-root', required=True, type=pathlib.Path)
    parser.add_argument('--accel', default='kvm', choices=('kvm', 'tcg'))
    parser.add_argument('--dns', action='store_true',
                        help='also require getaddrinfo to resolve localhost to 127.0.0.1 via the guest resolver')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    requests = set()
    markers = {f'/{arch}': ('NT61-' + secrets.token_hex(16)).encode()
               for arch in ('x86', 'x86_64')}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            marker = markers.get(self.path)
            if marker is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Length', str(len(marker)))
            self.end_headers()
            self.wfile.write(marker)
            requests.add(self.path)

        def log_message(self, *_args):
            pass

    with http.server.HTTPServer(('127.0.0.1', 0), Handler) as server:
        probes = []
        for arch in ('x86', 'x86_64'):
            probe = output / f'{arch}.exe'
            entry = 'probe@0' if arch == 'x86' else 'probe'
            subprocess.run(['zig', 'cc', '-target', f'{arch}-windows-gnu', '-O1', '-ffreestanding',
                            '-nostdlib', f'-Wl,-e,{entry}', f'-DPROBE_PORT={server.server_port}',
                            f'-DPROBE_PATH="/{arch}"', f'-DPROBE_MARKER="{markers[f"/{arch}"].decode()}"',
                            *(['-DPROBE_DNS'] if args.dns else []),
                            str(ROOT / 'scripts/fixtures/winsock-http-probe.c'), '-lkernel32', '-lws2_32',
                            '-o', str(probe)], check=True,
                           env={**os.environ, 'ZIG_GLOBAL_CACHE_DIR': str(output / 'zig-cache')})
            probes.append(str(probe))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            guest = subprocess.run([sys.executable, '-B', str(ROOT / 'scripts/test-windows-installers.py'),
                                    '--staging-root', str(args.staging_root.resolve()), '--output', str(output / 'guest'),
                                    '--gpu', 'virtio', '--network', '--accel', args.accel, '--memory-mb', '4096',
                                    '--program-timeout', '40', '--keep-disk', '--probe-exit-code', '0', *probes],
                                   cwd=ROOT, check=False)
        finally:
            server.shutdown()
            worker.join()

    result = {'passed': guest.returncode == 0 and requests == markers.keys(),
              'guest_probe_exit': guest.returncode, 'served_paths': sorted(requests),
              'dns_required': args.dns,
              'host_port': server.server_port, 'scope': 'Project guest: IPv4 TCP/HTTP, not Firefox or TLS'}
    (output / 'http-result.json').write_text(json.dumps(result, indent=2) + '\n')
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
