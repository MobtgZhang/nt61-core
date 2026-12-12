#!/usr/bin/env python3
"""Stage real external installers on a disposable NTFS disk and invoke guest CMD.

A successful boot or a loader rejection is never reported as installation success.
Serial diagnostics, screenshots and original package hashes are retained. This
uses the existing desktop boot harness, disposable disks and a private QMP socket.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
# Application redistributables (VC/UCRT and api-ms-win-* shims) come from the
# supplied package. The OS runtime must always come from our production image.
SYSTEM_DLLS = frozenset(('ntdll.dll', 'kernel32.dll', 'kernelbase.dll', 'advapi32.dll',
                        'bcrypt.dll', 'cryptbase.dll', 'ktmw32.dll', 'propsys.dll',
                        'crypt32.dll', 'wintrust.dll', 'user32.dll', 'gdi32.dll', 'shell32.dll',
                        'ole32.dll', 'oleaut32.dll', 'ws2_32.dll', 'wsock32.dll', 'secur32.dll',
                        'rpcrt4.dll', 'comdlg32.dll', 'comctl32.dll', 'shlwapi.dll'))
CMD_KEY = {' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
           '-': 'minus', '/': 'slash', '"': 'shift-apostrophe', '=': 'equal',
           '_': 'shift-minus', '(': 'shift-9', ')': 'shift-0', ',': 'comma'}
RUN_SUFFIX = re.compile(r' \[run=([0-9]+)\]$')
SCHED_SWITCH = re.compile(r'\[SCHED-SWITCH\] n=0x[0-9a-fA-F]{16} cur=0x[0-9a-fA-F]{16} '
                         r'next=0x[0-9a-fA-F]{16} nrsp=0x[0-9a-fA-F]{16}\r?\n')
CHILD_LINK = re.compile(r'^\[PE\] Child run=([0-9]+) \[run=([0-9]+)\]$')
PROGRESS = re.compile(
    r'^\[PE\] Progress .+: retired=(?P<retired>\d+) pc=0x(?P<pc>[0-9a-fA-F]+)'
    r'(?: runnable=(?P<runnable>\d+) waiting=(?P<waiting>\d+) suspended=(?P<suspended>\d+))?'
    r'(?: tid=(?P<tid>\d+)(?: module=(?P<module>.+) rva=0x(?P<rva>[0-9a-fA-F]+))?)?'
    r'(?: mapping=(?P<mapping>image|private) allocation_base=0x(?P<allocation_base>[0-9a-fA-F]+)'
    r'(?: code=(?P<code>[0-9a-fA-F]+))?)?(?: last_api=(?P<last_api>[^\s]+))?$'
)
TERMINAL_EVENTS = ('Cannot execute ', 'Guest execution fault in ', 'Guest exited ',
                   'Guest instruction budget exceeded in ', 'Guest wall-clock deadline exceeded in ')


def pe_records(serial):
    complete, _, _ = SCHED_SWITCH.sub('', serial).rpartition('\n')
    return [line for line in complete.splitlines() if line.startswith('[PE] ')]


def program_records(serial, guest):
    guest = guest.casefold()
    records = pe_records(serial)
    started = next((line for line in records if RUN_SUFFIX.sub('', line).casefold() == f'[pe] loading {guest}'), None)
    run = RUN_SUFFIX.search(started) if started else None
    if run:
        return [line for line in records if line.endswith(run[0])]
    return [line for line in records if guest in line.casefold()]


def terminal_record(records):
    return next((line for line in records if line.removeprefix('[PE] ').startswith(TERMINAL_EVENTS)), '')


def exit_code(record, guest):
    prefix = f'[PE] Guest exited {guest}: '
    record = RUN_SUFFIX.sub('', record)
    if not record.casefold().startswith(prefix.casefold()):
        return None
    code = record[len(prefix):]
    if not code.isascii() or not code.isdecimal() or len(code) > 10:
        return None
    value = int(code)
    return value if value <= 0xffffffff else None


def terminal_after_capture(serial, attempt):
    if not attempt.get('terminal_evidence_timeout') or not attempt.get('progress'):
        return ''
    run = RUN_SUFFIX.search(attempt['progress'][0])
    if run is None:
        return ''
    return terminal_record(line for line in pe_records(serial) if line.endswith(run[0]))


def child_records(serial, parent_records):
    if not parent_records or not (root := RUN_SUFFIX.search(parent_records[0])):
        return {}
    records = pe_records(serial)
    links = {}
    for line in records:
        if link := CHILD_LINK.fullmatch(line):
            links.setdefault(link[2], []).append(link[1])
    pending = [root[1]]
    descendants = {root[1]}
    children = {}
    while pending:
        parent = pending.pop()
        for child in links.get(parent, ()):
            if child in descendants:
                continue
            descendants.add(child)
            pending.append(child)
            children[child] = {'parent_run': int(parent), 'records': []}
    for line in records:
        if (run := RUN_SUFFIX.search(line)) and run[1] in children:
            children[run[1]]['records'].append(line)
    return children


def firefox_install_exited(attempt):
    if attempt['exit_code'] != 0:
        return False
    children = [child['records'] for child in attempt['child_runs'].values()]
    if any(not terminal_record(records) for records in children):
        return False
    if attempt['role'] == 'inner-installer':
        return pathlib.PureWindowsPath(attempt['command']).name.casefold() == 'setup.exe'
    for records in children:
        for record in records:
            line = RUN_SUFFIX.sub('', record)
            if line.startswith('[PE] Loading '):
                path = line.removeprefix('[PE] Loading ')
                if (pathlib.PureWindowsPath(path).name.casefold() == 'setup.exe'
                        and exit_code(terminal_record(records), path) == 0):
                    return True
    return False


def progress_sample(line):
    match = PROGRESS.fullmatch(RUN_SUFFIX.sub('', line))
    if not match:
        return None
    return {field: (value if field in ('module', 'mapping', 'code', 'last_api')
                    else int(value, 16 if field in ('pc', 'rva', 'allocation_base') else 10))
            for field, value in match.groupdict().items() if value is not None}


def timeout_observation(observations):
    if len(observations) < 2:
        return 'insufficient-progress-samples'
    previous, current = observations[-2:]
    if current['retired'] > previous['retired']:
        return 'retiring-instructions'
    if current['retired'] != previous['retired']:
        return 'undetermined'
    if previous.get('runnable') == current.get('runnable') == 0 and current.get('waiting', 0) > 0:
        return 'no-runnable-thread-with-waiters'
    if current.get('runnable', 0) > 0:
        return 'runnable-without-observed-retirement'
    return 'undetermined'


def stage_payload(source, target):
    """Keep the package's complete directory layout and application DLLs."""
    for path in source.parent.rglob('*'):
        if path.is_symlink():
            raise ValueError(f'payload symlinks are unsupported: {path}')
        if path.is_file() and (path.name.lower() in SYSTEM_DLLS or path.suffix.lower() == '.sys'):
            raise ValueError(f'payload must use the production system runtime: {path}')
    shutil.copytree(source.parent, target.parent, dirs_exist_ok=True)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def main(probe_interaction=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('installers', nargs='*', type=pathlib.Path)
    parser.add_argument('--inner-installers', nargs='*', type=pathlib.Path, default=[],
                        help='invoke extracted installers with their complete adjacent package tree')
    parser.add_argument('--payloads', nargs='*', type=pathlib.Path, default=[],
                        help='probe extracted executables with their complete adjacent application tree; does not install Firefox')
    parser.add_argument('--payloads-first', action='store_true',
                        help='try both main executables before slow self-extracting installers')
    parser.add_argument('--silent-nsis', action='store_true',
                        help='pass /S to each NSIS inner installer')
    parser.add_argument('--silent-firefox', action='store_true',
                        help='pass /S to the original Firefox installer')
    parser.add_argument('--installer-arg', action='append', default=[], metavar='ARG',
                        help='pass one argument to a single positional installer; repeat as needed and use = for flags')
    parser.add_argument('--verify-firefox', nargs=2, metavar=('PACKAGE_ARCH', 'CORE_DIR'),
                        help='check Firefox installation on the normally shut down NTFS disk')
    parser.add_argument('--probe-exit-code', type=int,
                        help='treat positional EXEs as runtime probes, not installers, and require this exit code')
    parser.add_argument('--arch', default='x86_64', choices=['x86_64', 'aarch64', 'loongarch64', 'riscv64'])
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--timeout', type=int, default=600)
    parser.add_argument('--program-timeout', type=int, default=90,
                        help='allow slow interpreted installers to finish before typing another command')
    parser.add_argument('--capture-interval', type=int, default=0, metavar='SECONDS',
                        help='retain screenshots when the running installer changes the screen')
    parser.add_argument('--memory-mb', type=int, default=8192)
    parser.add_argument('--gpu', choices=['virtio', 'ramfb'], default='ramfb')
    parser.add_argument('--network', action='store_true', help='attach a QEMU user-network NIC and capture packets')
    parser.add_argument('--keep-disk', action='store_true',
                        help='retain the disposable NTFS disk with guest writes for offline inspection or reboot')
    parser.add_argument('--shutdown-after-capture', action='store_true',
                        help='flush the retained disk by shutting down through the guest Start menu')
    parser.add_argument('--accel', choices=['tcg', 'kvm'], default='tcg',
                        help='QEMU acceleration; KVM requires an x86_64 host and guest')
    source_group = parser.add_mutually_exclusive_group()
    source_group.add_argument('--staging-root', type=pathlib.Path,
                        help='system tree containing esp/ and system/; defaults to the production staging tree')
    source_group.add_argument('--images-dir', type=pathlib.Path, help='inject fixtures into a copy of the built project disk')
    args = parser.parse_args()
    if not args.installers and not args.inner_installers and not args.payloads:
        parser.error('provide at least one installer or payload')
    if args.silent_nsis and not args.inner_installers:
        parser.error('--silent-nsis requires --inner-installers')
    if args.silent_firefox and (len(args.installers) != 1 or args.probe_exit_code is not None):
        parser.error('--silent-firefox requires one positional Firefox installer')
    if args.installer_arg:
        if (len(args.installers) != 1 or args.inner_installers or args.payloads
                or args.probe_exit_code is not None or args.silent_firefox):
            parser.error('--installer-arg requires a single positional installer')
        if any(not re.fullmatch(r'[a-zA-Z0-9 .\\/:"=_(),-]+', argument)
               for argument in args.installer_arg):
            parser.error('--installer-arg contains characters unsupported by the QMP keyboard')
    firefox = None
    if args.verify_firefox:
        package_arch, core = args.verify_firefox
        core = pathlib.Path(core).resolve()
        if (package_arch not in ('x86', 'amd64') or not (core / 'application.ini').is_file()
                or args.arch != 'x86_64' or args.payloads or args.probe_exit_code is not None
                or len(args.installers) + len(args.inner_installers) != 1):
            parser.error('--verify-firefox requires a single Firefox installer, an x86_64 guest, and matching x86/amd64 core files')
        if not (args.keep_disk and args.shutdown_after_capture):
            parser.error('--verify-firefox requires --keep-disk and --shutdown-after-capture')
        firefox = module('firefox_installation', ROOT / 'scripts/check-firefox-installation.py')
    if args.probe_exit_code is not None and (args.inner_installers or args.payloads or not 0 <= args.probe_exit_code <= 0xffffffff):
        parser.error('--probe-exit-code requires only positional EXEs and an unsigned 32-bit code')
    if probe_interaction is not None and args.probe_exit_code is None:
        parser.error('interactive probes require --probe-exit-code')
    if args.memory_mb <= 0:
        parser.error('--memory-mb must be positive')
    if args.capture_interval < 0:
        parser.error('--capture-interval must be nonnegative')
    if args.shutdown_after_capture and not args.keep_disk:
        parser.error('--shutdown-after-capture requires --keep-disk')
    if args.accel == 'kvm' and args.arch != 'x86_64':
        parser.error('--accel kvm requires --arch x86_64')
    installers = [p.resolve(strict=True) for p in args.installers]
    inner_installers = [p.resolve(strict=True) for p in args.inner_installers]
    payloads = [p.resolve(strict=True) for p in args.payloads]
    role = 'probe' if args.probe_exit_code is not None else 'installer'
    programs = [(path, f'tests/{role}{index}.exe', role)
                for index, path in enumerate(installers)]
    programs += [(path, f'tests/inner{index}/{path.name}', 'inner-installer')
                 for index, path in enumerate(inner_installers)]
    programs += [(path, f'tests/payload{index}/{path.name}', 'payload')
                 for index, path in enumerate(payloads)]
    if args.payloads_first:
        programs.sort(key=lambda program: program[2] != 'payload')
    boot = module('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    project = module('project_boot_evidence', ROOT / 'scripts/test-original-notepad.py')
    original_command = boot.command_for

    def digest(path):
        with path.open('rb') as stream:
            return hashlib.file_digest(stream, 'sha256').hexdigest()

    def stage_installers(root, out):
        manifest = []
        for installer, relative, role in programs:
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if role in ('inner-installer', 'payload'):
                stage_payload(installer, target)
            else:
                shutil.copyfile(installer, target)
            record = {'source': str(installer), 'guest_path': 'C:\\' + relative.replace('/', '\\'),
                      'role': role, 'sha256': digest(installer), 'bytes': installer.stat().st_size}
            if role in ('inner-installer', 'payload'):
                record['application_tree'] = [
                    {'path': str(path.relative_to(target.parent)), 'bytes': path.stat().st_size,
                     'sha256': digest(path)}
                    for path in sorted(target.parent.rglob('*')) if path.is_file()]
            manifest.append(record)
        (out / 'installers.json').write_text(json.dumps(manifest, indent=2) + '\n')

    def prepare(disk, out):
        source = args.staging_root.resolve() if args.staging_root else ROOT / 'build' / args.arch / 'ntfs'
        subprocess.run(['cargo', 'build', '-q', '-p', 'nt61-tools', '--bin', 'build-tool'], cwd=ROOT, check=True)
        with tempfile.TemporaryDirectory(prefix='installer-stage-') as directory:
            stage = pathlib.Path(directory)
            for tree in ('esp', 'system'):
                subprocess.run(['cp', '-a', '--reflink=auto', str(source / tree), str(stage / tree)], check=True)
            fixtures = stage / 'fixtures'
            fixtures.mkdir()
            stage_installers(fixtures, out)
            staged_bytes = sum(path.stat().st_size for path in stage.rglob('*') if path.is_file())
            size_mb = max(1536, ((staged_bytes * 5 // 4 // (1024 * 1024) + 255) // 128) * 128)
            with (out / 'fixture-build.log').open('w') as log:
                subprocess.run([str(ROOT / 'target/debug/build-tool'), '--build', 'image', '--arch', args.arch,
                                '--source-dir', str(stage), '--build-dir', str(stage), '--format-flag', 'ntfs',
                                '--size-mb', str(size_mb)], cwd=ROOT, check=True, stdout=log, stderr=subprocess.STDOUT)
                subprocess.run([str(ROOT / 'target/debug/build-tool'), '--cp', '--recursive', '--partition', '2',
                                '--src', str(fixtures), '--dst', f'{stage / "images/disk.img"}:/'],
                               cwd=ROOT, check=True, stdout=log, stderr=subprocess.STDOUT)
            # Transfer our disposable image instead of keeping two full copies
            # alive. Large complete application trees otherwise exhaust tmpfs
            # quotas before QEMU is even started.
            shutil.move(stage / 'images/disk.img', disk)

    def command(*positional, **keywords):
        result = original_command(*positional, **keywords)
        result[result.index('-m') + 1] = str(args.memory_mb)
        drive = next(index for index, option in enumerate(result) if ',id=hd0,' in option)
        result[drive] += ',werror=stop'
        if args.accel == 'kvm':
            result += ['-accel', 'kvm']
            result[result.index('-cpu') + 1] = 'host'
        # Present a real NIC for subsequent browser network validation. A NIC
        # being present alone is never evidence that the guest network works.
        out, disk = positional[1], pathlib.Path(positional[5])
        if args.network:
            network = result.index('-net')
            del result[network:network + 2]
            result += ['-netdev', 'user,id=firefoxnet', '-device', 'virtio-net-pci,netdev=firefoxnet']
            result += ['-object', f'filter-dump,id=firefoxtrace,netdev=firefoxnet,file={out / "network.pcap"}']
        if args.images_dir is None:
            prepare(disk, out)
        else:
            source = args.images_dir / 'disk.img'
            source_digest = digest(source)
            if digest(disk) != source_digest:
                raise RuntimeError('The disposable disk is not a byte-identical copy of the project image')
            with tempfile.TemporaryDirectory(prefix='nt61-installers-', dir=disk.parent) as directory:
                stage_installers(pathlib.Path(directory), out)
                subprocess.run([str(ROOT / 'target/debug/build-tool'), '--cp', '--recursive', '--partition', '2',
                                '--src', directory, '--dst', f'{disk}:/'], cwd=ROOT, check=True)
            (out / 'project-image.json').write_text(json.dumps({'source': str(source),
                'source_sha256': source_digest, 'boot_disk_sha256': digest(disk)}, indent=2) + '\n')
        return result

    def check(qmp, out, screen, *unused):
        if not project.project_boot_verified((out / 'serial.log').read_text(errors='replace')):
            return {'passed': False, 'error': 'Project boot-chain markers were not observed'}
        def key(value):
            qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 60'})
            time.sleep(.18)
        def text(value):
            for character in value:
                if 'A' <= character <= 'Z':
                    key('shift-' + character.lower())
                else:
                    key(CMD_KEY.get(character, character))
        def click(x, y):
            width, height = screen['width'], screen['height']
            qmp.call('input-send-event', events=[
                {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // (width - 1)}},
                {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // (height - 1)}}])
            for down in (True, False):
                qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
                time.sleep(.2)
        key('esc')
        click(26, screen['height'] - 20)
        time.sleep(.6)
        text('cmd')
        time.sleep(.6)
        key('ret')
        time.sleep(1)
        console = out / 'cmd-open.ppm'
        qmp.call('screendump', filename=str(console))
        width, height = screen['width'], screen['height']
        focus = project.locate_console(console.read_bytes()[-width * height * 3:], width, height)
        if focus is None:
            return {'passed': False, 'error': 'Could not locate the project Command Prompt; see cmd-open.ppm'}
        click(*focus)
        key('ctrl-c')
        # These are supporting observations only. Do not infer installer API
        # compatibility from the built-in shell's own registry/network code.
        preflight = [
                ('network', 'ipconfig /all'),
                ('icmp', 'ping -n 2 10.0.2.2')] if args.network else []
        preflight.append(('registry', 'reg query "hklm\\software\\microsoft\\windows nt\\currentversion" /v productname'))
        for name, command in preflight:
            text('cls')
            key('ret')
            time.sleep(1)
            text(command)
            key('ret')
            time.sleep(4 if name == 'icmp' else 1)
            qmp.call('screendump', filename=str(out / f'preflight-{name}.ppm'))
        attempts = []
        block_io_error = None
        for index, (installer, relative, role) in enumerate(programs):
            command = '\\' + relative.replace('/', '\\').lower()
            guest = 'C:' + command
            silent = (args.silent_nsis and role == 'inner-installer'
                      or args.silent_firefox and role == 'installer')
            arguments = ['/S'] if silent else args.installer_arg if role == 'installer' else []
            serial_path = out / 'serial.log'
            before = len(serial_path.read_text(errors='replace'))
            click(*focus)
            key('ctrl-c')
            text('cls')
            key('ret')
            time.sleep(1)
            text(' '.join([command, *arguments]))
            key('ret')
            if probe_interaction is not None:
                probe_interaction(qmp, out, index, click)
            deadline = time.monotonic() + args.program_timeout
            diagnostic = ''
            next_capture = 0
            captures = []
            capture_error = None
            previous_frame = None
            terminal_observed_at = None
            next_block_check = 0
            while time.monotonic() < deadline:
                delta = serial_path.read_text(errors='replace')[before:]
                progress = program_records(delta, guest)
                diagnostic = terminal_record(progress)
                now = time.monotonic()
                if now >= next_block_check:
                    next_block_check = now + 1
                    block_io_error = boot.block_io_error(qmp)
                    if block_io_error is not None:
                        break
                if diagnostic:
                    if terminal_observed_at is None:
                        # Allow the runtime to emit trailing fault context and child records.
                        terminal_observed_at = now
                    if now - terminal_observed_at >= .75 and all(
                        terminal_record(child['records']) for child in child_records(delta, progress).values()
                    ):
                        break
                if args.capture_interval and progress and capture_error is None and now >= next_capture:
                    next_capture = now + args.capture_interval
                    frame = out / f'installer{index}-running-{len(captures):03d}.ppm'
                    try:
                        qmp.call('screendump', filename=str(frame))
                        frame_digest = digest(frame)
                        if frame_digest == previous_frame:
                            frame.unlink()
                        else:
                            previous_frame = frame_digest
                            captures.append(frame.name)
                    except (OSError, RuntimeError) as error:
                        capture_error = str(error)
                time.sleep(.25)
            screenshot_error = None
            try:
                qmp.call('screendump', filename=str(out / f'installer{index}.ppm'))
            except (OSError, RuntimeError) as error:
                screenshot_error = str(error)
            delta = serial_path.read_text(errors='replace')[before:]
            progress = program_records(delta, guest)
            diagnostic = diagnostic or terminal_record(progress)
            samples = [sample for line in progress if (sample := progress_sample(line)) is not None]
            code = exit_code(diagnostic, guest)
            children = child_records(delta, progress)
            pending_children = [run for run, child in children.items() if not terminal_record(child['records'])]
            attempts.append({'source': str(installer), 'command': guest,
                             'arguments': arguments,
                             'role': role,
                             'invocation_observed': bool(progress),
                             'loader_rejection_observed': 'Cannot execute ' in diagnostic,
                             'execution_fault_observed': 'Guest execution fault ' in diagnostic,
                             'execution_exit_observed': code is not None,
                             'exit_code': code,
                             'instruction_budget_exhausted': 'Guest instruction budget exceeded ' in diagnostic,
                             'guest_wall_clock_timeout': 'Guest wall-clock deadline exceeded ' in diagnostic,
                             'progress': progress,
                             'last_progress_sample': samples[-1] if samples else None,
                             'child_runs': children,
                             'diagnostic': diagnostic,
                             'installation_verified': False})
            if screenshot_error is not None:
                attempts[-1]['screenshot_error'] = screenshot_error
            if args.capture_interval:
                attempts[-1]['running_screenshots'] = captures
                if capture_error is not None:
                    attempts[-1]['running_screenshot_error'] = capture_error
            if role == 'probe':
                attempts[-1]['probe_passed'] = code == args.probe_exit_code
            if block_io_error is not None:
                attempts[-1]['qemu_block_io_error'] = block_io_error
            elif not diagnostic:
                attempts[-1]['terminal_evidence_timeout'] = True
                attempts[-1]['last_observed_progress'] = progress[-1] if progress else None
                attempts[-1]['timeout_observation'] = timeout_observation(samples) if progress else 'invocation-not-observed'
            if pending_children:
                attempts[-1]['child_runs_without_terminal_evidence'] = pending_children
            if block_io_error is not None or not diagnostic or pending_children:
                break
        probes_passed = (args.probe_exit_code is not None and len(attempts) == len(programs)
                         and all(attempt['probe_passed'] for attempt in attempts))
        firefox_exited = firefox is not None and len(attempts) == 1 and firefox_install_exited(attempts[0])
        result = {'passed': block_io_error is None and (probes_passed or firefox_exited), 'installation_verified': False,
                  'scope': 'real guest CMD invocation on disposable NTFS disk', 'attempts': attempts}
        if block_io_error is not None:
            result['error'] = 'QEMU paused after a host block I/O error'
            result['qemu_block_io_error'] = block_io_error
        (out / 'installation-results.json').write_text(json.dumps(result, indent=2) + '\n')
        if args.shutdown_after_capture and block_io_error is None:
            key('esc')
            click(26, height - 20)
            qmp.call('screendump', filename=str(out / 'shutdown-menu.ppm'))
            click(*boot.start_menu_shutdown_point(screen))
            result['shutdown_requested'] = True
        return result

    boot.command_for = command
    boot.check_start_menu = check
    staged_images = args.staging_root / 'images' if args.staging_root else None
    images = args.images_dir
    if images is None and staged_images is not None and (staged_images / 'disk.img').is_file():
        images = staged_images
    options = SimpleNamespace(output=args.output, timeout=args.timeout, cpus=4, gpu=args.gpu,
                              format='ntfs', launcher='qemu', input_rounds=1,
                              memory_gib=4 if args.memory_mb == 4096 else 8,
                              keep_disk=args.keep_disk,
                              wait_for_shutdown=args.shutdown_after_capture,
                              images_dir=images.resolve() if images else None)
    passed = boot.run(args.arch, options)
    result_path = args.output.resolve() / args.arch / 'result.json'
    result = json.loads(result_path.read_text())
    evidence_path = result_path.parent / 'installation-results.json'
    if args.shutdown_after_capture:
        serial = (result_path.parent / 'serial.log').read_text(errors='replace')
        result['guest_shutdown_verified'] = (
            result.get('qemu_shutdown_returncode') == 0
            and '[SESSION] shutting down' in serial)
        interaction = result.get('interaction', {})
        attempts = interaction.get('attempts', [])
        if attempts and (late := terminal_after_capture(serial, attempts[-1])):
            attempts[-1]['terminal_after_capture'] = late
        if evidence_path.is_file() and interaction:
            if 'qemu_shutdown_block_io_error' in result:
                interaction.update(passed=False, error=result['error'],
                                   qemu_shutdown_block_io_error=result['qemu_shutdown_block_io_error'])
            evidence_path.write_text(json.dumps(interaction, indent=2) + '\n')
    if firefox is not None and evidence_path.is_file():
        evidence = json.loads(evidence_path.read_text())
        offline_path = result_path.parent / 'firefox-offline.json'
        offline = None
        if result['guest_shutdown_verified']:
            try:
                offline = firefox.inspect(pathlib.Path(result['retained_disk']), core, package_arch, 'installed')
            except Exception as error:
                offline = {'passed': False, 'error': f'{type(error).__name__}: {error}'}
            offline_path.write_text(json.dumps(offline, indent=2) + '\n')
        passed = bool(passed and offline and offline['passed'])
        evidence.update(passed=passed, installation_verified=passed)
        evidence['attempts'][0]['installation_verified'] = passed
        if offline is not None:
            evidence['offline_report'] = str(offline_path)
        evidence_path.write_text(json.dumps(evidence, indent=2) + '\n')
        result['interaction'].update(evidence)
        result['passed'] = passed
        if not passed and (result['guest_shutdown_verified'] or 'error' not in result):
            result['error'] = 'Firefox installation verification failed (see installation-results.json)'
    if (args.probe_exit_code is None and result.get('interaction', {}).get('attempts')
            and result.get('error') == 'Desktop reached, but animation, login, full-frame, or input checks failed'):
        result['error'] = 'Installer attempts completed; installation remains unverified (see installation-results.json)'
    if args.shutdown_after_capture or args.probe_exit_code is None:
        result_path.write_text(json.dumps(result, indent=2) + '\n')
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
