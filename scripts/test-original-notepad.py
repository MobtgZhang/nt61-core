#!/usr/bin/env python3
"""Boot the NT61 project image to exercise original Notepad and SDK MUI fixtures."""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import shutil
import struct
import subprocess
import tempfile
import time
import tomllib
from types import SimpleNamespace


ROOT = pathlib.Path(__file__).resolve().parents[1]
MACHINES = {'notepad64.exe': 0x8664, 'notepad32.exe': 0x014c}
SAVE_PAYLOADS = {'notepad64.exe': 'ntcompatx64', 'notepad32.exe': 'ntcompatx86'}
PROJECT_BOOT_MARKERS = (
    '[BOOTMGR] framebuffer mailbox:',
    '[WINLOAD] os_loader_run entered',
    '[KERNEL] boot mode start-session-manager',
)
SCHED_SWITCH = re.compile(
    rb'\[SCHED-SWITCH\] n=0x[0-9a-f]{16} cur=0x[0-9a-f]{16}'
    rb' next=0x[0-9a-f]{16} nrsp=0x[0-9a-f]{16}\r?\n', re.IGNORECASE
)
MUI_FIXTURES = {
    'mui-absent/Sample.dll': ('batch-main.pe', 0x8664),
    'mui-batch/Sample.dll': ('batch-main.pe', 0x8664),
    'mui-batch/zh-CN/Sample.dll.mui': ('batch-zh-CN.pe', 0x014c),
    'mui-batch/en-US/Sample.dll.mui': ('batch-en-US.pe', 0x014c),
    'mui-built/Sample.dll': ('built-main.pe', 0x8664),
    'mui-built/zh-CN/Sample.dll.mui': ('built-zh-CN.pe', 0x8664),
}


def validate_image(path, machine):
    data = path.read_bytes()
    if len(data) < 64 or data[:2] != b'MZ':
        raise ValueError(f'Missing DOS header in {path}')
    (pe_offset,) = struct.unpack_from('<I', data, 0x3c)
    if pe_offset < 64 or pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b'PE\0\0':
        raise ValueError(f'Missing or truncated PE header in {path}')
    actual_machine, section_count, _, _, _, optional_size, _ = struct.unpack_from(
        '<HHIIIHH', data, pe_offset + 4)
    if actual_machine != machine:
        raise ValueError(f'Unexpected PE machine in {path}; expected 0x{machine:04x}')
    optional_start = pe_offset + 24
    section_table = optional_start + optional_size
    sections_end = section_table + section_count * 40
    expected_magic, minimum_optional_size = (0x20b, 112) if machine == 0x8664 else (0x10b, 96)
    if (optional_size < minimum_optional_size or section_count == 0 or sections_end > len(data)
            or struct.unpack_from('<H', data, optional_start)[0] != expected_magic):
        raise ValueError(f'Invalid optional header or section table in {path}')
    for section in range(section_table, sections_end, 40):
        raw_size, raw_start = struct.unpack_from('<II', data, section + 16)
        if raw_size and (raw_start < sections_end or raw_start + raw_size > len(data)):
            raise ValueError(f'Invalid section data range in {path}')
    return hashlib.sha256(data).hexdigest()


def guest_records(data, guest_path):
    complete_records, _, _ = SCHED_SWITCH.sub(b'', data).rpartition(b'\n')
    lines = complete_records.decode(errors='replace').splitlines()
    return [line for line in lines if guest_path.casefold() in line.casefold()]


def guest_finished(lines):
    prefixes = ('[pe] guest exited ', '[pe] cannot execute ', '[pe] guest execution fault in ',
                '[pe] guest instruction budget exceeded in ', '[pe] guest wall-clock deadline exceeded in ')
    return any(line.casefold().startswith(prefixes) for line in lines)


def has_guest_record(lines, expected):
    return any(re.sub(r' \[run=[0-9]+\]$', '', line).casefold() == expected.casefold()
               for line in lines)


def project_boot_verified(serial):
    position = 0
    for marker in PROJECT_BOOT_MARKERS:
        found = serial.find(marker, position)
        if found < 0:
            return False
        position = found + len(marker)
    return True


def locate_editor(frame, baseline, width, height):
    row_size = width * 3
    white_run = re.compile(rb'(?:\xff\xff\xff){160,}')
    widest = None
    for top in range(40, height - 100):
        start = top * row_size
        for run in white_run.finditer(frame, start, start + row_size):
            left = (run.start() - start + 2) // 3
            right = (run.end() - start) // 3
            if widest is not None and right - left <= widest[2] - widest[0]:
                continue
            white = b'\xff' * ((right - left) * 3)
            if baseline[start + left * 3:start + right * 3] == white:
                continue
            if all(frame[row * row_size + left * 3:row * row_size + right * 3] == white
                   for row in range(top + 1, top + 25)):
                widest = (left, top, right)
    return widest


def editor_disappeared(frame, width, area):
    left, top, right = area
    white_pixels = 0
    for row in range(top, top + 25):
        start = (row * width + left) * 3
        for index in range(start, start + (right - left) * 3, 3):
            white_pixels += frame[index:index + 3] == b'\xff\xff\xff'
    return white_pixels * 2 < (right - left) * 25


def locate_console(frame, width, height):
    row_size = width * 3
    console_run = re.compile(rb'(?:\x0c\x0c\x0c){160,}')
    for row in range(40, height - 100):
        offset = row * row_size
        match = console_run.search(frame, offset, offset + row_size)
        if match is not None and match.start() % 3 == 0:
            start, end = match.span()
            below = row_size * 30
            if frame[start + below:end + below] == match[0]:
                return (start + end - 2 * offset) // 6, row + 15
    return None


def editor_glyphs(frame, width, area, baseline=None):
    left, top, right = area
    edge = min(right, left + 160)
    row_size = width * 3
    if baseline is None:
        first_candidate = max(0, top - 25)
        while top > first_candidate:
            previous = (top - 1) * row_size + left * 3
            row = frame[previous:previous + (edge - left) * 3]
            white = sum(row[index:index + 3] == b'\xff\xff\xff'
                        for index in range(0, len(row), 3))
            if white * 2 <= edge - left:
                break
            top -= 1
    pixels = set()
    for y in range(top, top + 25):
        for x in range(left, edge):
            start = y * row_size + x * 3
            if (max(frame[start:start + 3]) <= 200 and
                    (baseline is None or baseline[start:start + 3] == b'\xff\xff\xff')):
                pixels.add((x - left, y - top))
    return pixels


def probe(qmp, out, screen, digests, satellite_digests, mui_digests, window_digests,
          project_image, *, persistence=None, saved_glyphs=None):
    def key(name):
        qmp.call('human-monitor-command', **{'command-line': f'sendkey {name} 40'})
        time.sleep(.13)

    def text(value):
        names = {'\\': 'backslash', ':': 'shift-semicolon', '.': 'dot'}
        for char in value:
            key(names.get(char, char))

    width, height = screen['width'], screen['height']
    row_size = width * 3
    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // (width - 1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // (height - 1)}},
        ])

    def click(x, y):
        move(x, y)
        for pressed in (True, False):
            qmp.call('input-send-event', events=[
                {'type': 'btn', 'data': {'button': 'left', 'down': pressed}},
            ])
            time.sleep(.2)

    def capture(name):
        path = out / f'{name}.ppm'
        qmp.call('screendump', filename=str(path))
        return path.read_bytes()[-row_size * height:]

    def edits(frame, baseline, area):
        return len(editor_glyphs(frame, width, area, baseline))

    def close_button(frame, area):
        _, top, right = area
        for y in range(max(0, top - 100), top):
            for x in range(max(0, right - 45), min(width - 8, right + 30)):
                start = y * row_size + x * 3
                pixels = frame[start:start + 24]
                if all(red > green + 60 and red > blue + 60 for red, green, blue in
                       zip(pixels[::3], pixels[1::3], pixels[2::3])):
                    return x + 4, y

    key('esc')
    click(26, height - 20)
    time.sleep(.5)
    text('cmd')
    time.sleep(.5)
    key('ret')
    time.sleep(1)
    console_focus = locate_console(capture('cmd-open'), width, height)
    if console_focus is None:
        return {'passed': False, 'error': 'Could not locate the project Command Prompt; see cmd-open.ppm'}

    serial = out / 'serial.log'
    def read_records(offset, guest_path):
        with serial.open('rb') as stream:
            stream.seek(offset)
            return guest_records(stream.read(), guest_path)

    def launch(name, argument=None):
        time.sleep(.5)
        click(*console_focus)
        key('ctrl-c')
        text('\\' + name.lower())
        if argument is not None:
            key('spc')
            text(argument)
        move(width - 2, height - 2)
        key('ret')

    def exit_probe(name):
        guest_path = f'C:\\{name}'
        offset = serial.stat().st_size
        launch(name)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            lines = read_records(offset, guest_path)
            if guest_finished(lines):
                break
            time.sleep(.25)
        expected = f'[PE] Guest exited {guest_path}: 0'
        passed = has_guest_record(lines, expected)
        if not passed:
            capture(f'{name}-failed')
        return {'passed': passed, 'serial': lines}

    mui_result = None
    if mui_digests:
        mui_result = exit_probe('muiprobe.exe')
        mui_result.update(boot_image=project_image, fixture_sha256=mui_digests)
        (out / 'mui-runtime.json').write_text(json.dumps(mui_result, indent=2) + '\n')

    records = []
    for name, digest in digests.items():
        guest_path = f'C:\\{name}'
        saved_path = f'c:\\{pathlib.Path(name).stem}.txt'
        reopening = persistence == 'reopen'
        offset = serial.stat().st_size
        before = capture(f'{name}-before')
        launch(name, saved_path if reopening else None)
        running = f'[PE] Running {guest_path}'
        exited = f'[PE] Guest exited {guest_path}:'

        area = None
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            lines = read_records(offset, guest_path)
            if guest_finished(lines):
                break
            if has_guest_record(lines, running):
                opened = capture(f'{name}-open')
                area = locate_editor(opened, before, width, height)
                if area:
                    break
            time.sleep(.25)

        echoed = False
        save_dialog_opened = False
        close = None
        if area:
            click(area[0] + 8, area[1] + 8)
            move(width - 2, height - 2)
            time.sleep(.25)
            empty = capture(f'{name}-empty')
            if reopening:
                actual = editor_glyphs(empty, width, area)
                expected = saved_glyphs[name]
                echoed = (len(expected) >= 20 and
                          len(actual & expected) * 10 >= len(actual | expected) * 9)
            else:
                typed = SAVE_PAYLOADS[name] if persistence else 'ntcompat'
                text(typed)
                with_text = capture(f'{name}-typed')
                if persistence:
                    saved_glyphs[name] = editor_glyphs(with_text, width, area, empty)
                    echoed = len(saved_glyphs[name]) >= 20
                    key('ctrl-s')
                    deadline = time.monotonic() + 8
                    while time.monotonic() < deadline:
                        dialog = capture(f'{name}-save-dialog')
                        changed = sum(before != after for before, after in zip(with_text[::12], dialog[::12]))
                        if changed >= 3000:
                            save_dialog_opened = True
                            break
                        time.sleep(.2)
                    if save_dialog_opened:
                        key('ctrl-a')
                        text(saved_path)
                        key('ret')
                        time.sleep(1)
                        capture(f'{name}-saved')
                    else:
                        for _ in typed:
                            key('backspace')
                else:
                    for _ in typed:
                        key('backspace')
                    erased = capture(f'{name}-erased')
                    echoed = edits(with_text, empty, area) >= 20 and edits(erased, empty, area) < 20
            close = close_button(opened, area)
            if close:
                click(*close)
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline and not guest_finished(read_records(offset, guest_path)):
                    time.sleep(.25)
        after = capture(f'{name}-after')
        lines = read_records(offset, guest_path)
        linked = has_guest_record(lines, running)
        normal_exit = has_guest_record(lines, f'{exited} 0')
        closed = close is not None and editor_disappeared(after, width, area)
        interaction = {'save': 'typing_visible', 'reopen': 'saved_text_visible'}.get(
            persistence, 'typing_visible_and_reversible')
        record = {'image': name, 'sha256': digest, 'zh_cn_mui_sha256': satellite_digests.get(name),
                        'linked': linked, 'window_opened': area is not None,
                        interaction: echoed, 'window_closed': closed,
                        'exit_status_zero': normal_exit, 'serial': lines,
                        'passed': linked and area is not None and echoed and closed and normal_exit}
        if persistence == 'save':
            record['save_dialog_opened'] = save_dialog_opened
            record['passed'] &= save_dialog_opened
        records.append(record)
    result = {'passed': all(record['passed'] for record in records), 'original_programs': records}
    if records:
        result['boot_image'] = project_image
        (out / 'original-notepad.json').write_text(json.dumps(result, indent=2) + '\n')
    if mui_result is not None:
        result['passed'] &= mui_result['passed']
        result['mui_runtime'] = mui_result
    if window_digests:
        window_probes = {name: exit_probe(name) for name in window_digests}
        window_result = {'passed': all(probe['passed'] for probe in window_probes.values()),
                         'boot_image': project_image, 'fixture_sha256': window_digests, 'probes': window_probes}
        (out / 'window-hit-test.json').write_text(json.dumps(window_result, indent=2) + '\n')
        result['passed'] &= window_result['passed']
        result['window_hit_test'] = window_result
    if persistence == 'save' and result['passed']:
        with (ROOT / 'docs/desktop/win7-metrics.toml').open('rb') as source:
            metrics = tomllib.load(source)
        menu = metrics['start_menu']
        menu_width = min(menu['width'], width - 4)
        left_width = menu_width * menu['left_pane_width'] // menu['width']
        button_width = min(menu['power_button_width'],
                           max(0, menu_width - left_width - 24 - menu['power_arrow_width']))
        click(26, height - 20)
        capture('shutdown-menu')
        click(14 + left_width + button_width // 2,
              height - metrics['screen']['taskbar_height'] - 36 + menu['power_button_height'] // 2)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--x64', type=pathlib.Path)
    parser.add_argument('--x86', type=pathlib.Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--mui-only', action='store_true', help='Run only the SDK MUI fixture on the project image')
    mode.add_argument('--window-only', action='store_true', help='Run only the window probes on the project image')
    parser.add_argument('--x64-mui', type=pathlib.Path, help='Optional original x64 zh-CN satellite')
    parser.add_argument('--x86-mui', type=pathlib.Path, help='Optional original x86 zh-CN satellite')
    parser.add_argument('--sdk-mui-fixtures', type=pathlib.Path, help='Optional verified muigen SDK fixture directory')
    parser.add_argument('--sdk-mui-probe', type=pathlib.Path, help='CRT-free x64 executable built from verify-project.c')
    parser.add_argument('--window-probes', nargs=2, type=pathlib.Path, metavar=('X64', 'X86'),
                        help='Optional CRT-free x64 and x86 executables built from project-window-hit-test.c')
    parser.add_argument('--output', required=True, type=pathlib.Path)
    parser.add_argument('--images-dir', type=pathlib.Path, help='Directory containing the x86-64 NTFS project build output')
    parser.add_argument('--expected-image-sha256', help='Pin the SHA-256 of the project disk before fixture injection')
    parser.add_argument('--kvm', action='store_true', help='Run QEMU with KVM and the host CPU')
    parser.add_argument('--check-persistence', action='store_true',
                        help='Save distinct files, verify their disk bytes, and reopen them after booting again')
    parser.add_argument('--timeout', type=float, default=240)
    args = parser.parse_args()
    if args.check_persistence and (args.mui_only or args.window_only):
        parser.error('--check-persistence requires both original Notepad programs')
    if (args.sdk_mui_fixtures is None) != (args.sdk_mui_probe is None):
        parser.error('--sdk-mui-fixtures and --sdk-mui-probe must be supplied together')
    if args.expected_image_sha256 is not None and not re.fullmatch(r'[0-9a-fA-F]{64}', args.expected_image_sha256):
        parser.error('--expected-image-sha256 requires 64 hexadecimal characters')
    if args.window_only:
        if any((args.x64, args.x86, args.x64_mui, args.x86_mui, args.sdk_mui_fixtures)):
            parser.error('--window-only does not take Notepad executables, satellites, or SDK MUI fixtures')
        if args.window_probes is None:
            parser.error('--window-only requires --window-probes')
        sources = {}
    elif args.mui_only:
        if any((args.x64, args.x86, args.x64_mui, args.x86_mui, args.window_probes)):
            parser.error('--mui-only does not take Notepad executables, satellites, or window probes')
        if args.sdk_mui_fixtures is None:
            parser.error('--mui-only requires --sdk-mui-fixtures and --sdk-mui-probe')
        sources = {}
    else:
        if args.x64 is None or args.x86 is None:
            parser.error('--x64 and --x86 are required unless --mui-only or --window-only is selected')
        sources = dict(zip(MACHINES, (args.x64.resolve(), args.x86.resolve())))
    satellites = {name: source.resolve() for name, source in
                  zip(MACHINES, (args.x64_mui, args.x86_mui)) if source is not None}
    mui_fixtures = {}
    if args.sdk_mui_fixtures is not None:
        mui_fixtures = {destination: (args.sdk_mui_fixtures / source, machine)
                        for destination, (source, machine) in MUI_FIXTURES.items()}
        mui_fixtures['muiprobe.exe'] = (args.sdk_mui_probe, 0x8664)
    window_fixtures = dict(zip(('hit64.exe', 'hit32.exe'), zip(args.window_probes or (), MACHINES.values())))
    try:
        digests = {name: validate_image(source, MACHINES[name]) for name, source in sources.items()}
        satellite_digests = {name: validate_image(source, MACHINES[name])
                             for name, source in satellites.items()}
        mui_digests = {name: validate_image(source, machine)
                       for name, (source, machine) in mui_fixtures.items()}
        window_digests = {name: validate_image(source, machine)
                          for name, (source, machine) in window_fixtures.items()}
    except (OSError, ValueError) as error:
        parser.error(str(error))
    images_dir = (args.images_dir or ROOT / 'build/x86_64/ntfs/images').resolve()
    project_disk = images_dir / 'disk.img'
    project_image = {'path': str(project_disk), 'boot_chain_verified': False, 'boot_markers': PROJECT_BOOT_MARKERS}
    build_tool = ROOT / 'target/debug/build-tool'
    spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    base_command = boot.command_for
    base_interaction = boot.check_start_menu
    persistence = 'save' if args.check_persistence else None
    saved_glyphs = {}
    saved_disk = None

    def acceleration(command_line):
        if args.kvm:
            command_line[command_line.index('-machine') + 1] = 'q35,accel=kvm'
            command_line[command_line.index('-cpu') + 1] = 'host'
        return command_line

    def command(arch, out, qmp_path, cpus, gpu, disk_copy, image_format, images_dir):
        if saved_disk is not None:
            def copy_saved_disk(destination):
                subprocess.run(['cp', '--reflink=auto', '--sparse=always', saved_disk, destination], check=True)
                with destination.open('rb') as disk:
                    copied_digest = hashlib.file_digest(disk, 'sha256').hexdigest()
                if copied_digest != project_image['source_sha256']:
                    raise RuntimeError('The reboot disk differs from the saved Notepad disk')
                project_image.update(base_sha256=copied_digest, boot_disk_sha256=copied_digest)

            return acceleration(base_command(arch, out, qmp_path, cpus, gpu, disk_copy,
                                             image_format, images_dir, prepare_disk=copy_saved_disk))
        with project_disk.open('rb') as disk:
            project_image['source_sha256'] = hashlib.file_digest(disk, 'sha256').hexdigest()
        evidence = out / 'project-image.json'
        if args.expected_image_sha256 is not None:
            project_image['expected_source_sha256'] = args.expected_image_sha256.lower()
            if project_image['source_sha256'] != project_image['expected_source_sha256']:
                evidence.write_text(json.dumps(project_image, indent=2) + '\n')
                raise RuntimeError('The source disk differs from the pinned project build output')
        result = acceleration(base_command(arch, out, qmp_path, cpus, gpu, disk_copy,
                                           image_format, images_dir))
        with disk_copy.open('rb') as disk:
            project_image['base_sha256'] = hashlib.file_digest(disk, 'sha256').hexdigest()
        evidence.write_text(json.dumps(project_image, indent=2) + '\n')
        if project_image['source_sha256'] != project_image['base_sha256']:
            raise RuntimeError('The disposable disk differs from the project build output before fixture injection')
        with tempfile.TemporaryDirectory(prefix='notepad-inputs-', dir=disk_copy.parent) as directory:
            staging = pathlib.Path(directory)
            for name, source in sources.items():
                shutil.copyfile(source, staging / name)
            for name, (source, _) in window_fixtures.items():
                shutil.copyfile(source, staging / name)
            if satellites:
                language = staging / 'zh-CN'
                language.mkdir()
                for name, source in satellites.items():
                    shutil.copyfile(source, language / f'{name}.mui')
                settings = staging / 'Windows' / 'NT61'
                settings.mkdir(parents=True)
                (settings / 'ui-language').write_text('zh-CN\n', encoding='ascii')
                project_image['ui_language'] = 'zh-CN'
            for name, (source, _) in mui_fixtures.items():
                destination = staging / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
            try:
                subprocess.run([str(build_tool), '--cp', '--recursive', '--partition', '2',
                                '--src', str(staging), '--dst', f'{disk_copy}:/'], cwd=ROOT, check=True)
            except subprocess.CalledProcessError as error:
                raise RuntimeError(f'Fixture injection failed with exit code {error.returncode}') from error
        with disk_copy.open('rb') as disk:
            project_image['boot_disk_sha256'] = hashlib.file_digest(disk, 'sha256').hexdigest()
        evidence.write_text(json.dumps(project_image, indent=2) + '\n')
        return result

    def interaction(qmp, out, screen, rounds):
        serial = (out / 'serial.log').read_text(errors='replace')
        project_image['boot_chain_verified'] = project_boot_verified(serial)
        (out / 'project-image.json').write_text(json.dumps(project_image, indent=2) + '\n')
        if not project_image['boot_chain_verified']:
            return {'passed': False, 'error': 'Project Bootmgr, Winload, and kernel markers were not observed in order'}
        initial = base_interaction(qmp, out, screen, rounds)
        if initial['passed']:
            result = probe(qmp, out, screen, digests, satellite_digests, mui_digests, window_digests,
                           project_image, persistence=persistence, saved_glyphs=saved_glyphs)
            initial.update(result)
        return initial

    boot.command_for = command
    boot.check_start_menu = interaction
    options = SimpleNamespace(output=args.output, timeout=args.timeout, cpus=4, gpu='ramfb',
                              format='ntfs', launcher='qemu', input_rounds=1,
                              images_dir=images_dir, keep_disk=args.check_persistence,
                              wait_for_shutdown=args.check_persistence)
    boot_passed = boot.run('x86_64', options)
    if not args.check_persistence:
        return 0 if boot_passed else 1

    out = args.output.resolve() / 'x86_64'
    saved_disk = out / 'disk.img'
    files = {}
    if saved_disk.is_file():
        for name, payload in SAVE_PAYLOADS.items():
            filename = f'{pathlib.Path(name).stem}.txt'
            extracted = out / filename
            result = subprocess.run([str(build_tool), '--cp', '--partition', '2',
                                     '--src', f'{saved_disk}:/{filename}', '--dst', str(extracted)],
                                    capture_output=True, text=True, timeout=60)
            actual = extracted.read_bytes() if result.returncode == 0 and extracted.is_file() else b''
            files[name] = {'filename': filename, 'passed': actual == payload.encode('ascii'),
                           'size': len(actual), 'sha256': hashlib.sha256(actual).hexdigest()}
            if result.returncode:
                files[name]['error'] = result.stderr.strip() or result.stdout.strip()

    save_report = json.loads((out / 'result.json').read_text())
    shutdown_observed = (save_report.get('qemu_shutdown_returncode') == 0 and
                         '[SESSION] shutting down' in (out / 'serial.log').read_text(errors='replace'))
    reboot_passed = False
    disk_digest = None
    if boot_passed and shutdown_observed and len(files) == len(MACHINES) and all(record['passed'] for record in files.values()):
        with saved_disk.open('rb') as disk:
            disk_digest = hashlib.file_digest(disk, 'sha256').hexdigest()
        project_image = {'path': str(saved_disk), 'source_sha256': disk_digest,
                         'boot_chain_verified': False, 'boot_markers': PROJECT_BOOT_MARKERS}
        persistence = 'reopen'
        mui_digests = window_digests = {}
        options.output = args.output / 'reboot'
        options.keep_disk = False
        options.wait_for_shutdown = False
        reboot_passed = boot.run('x86_64', options)

    evidence = {'passed': boot_passed and reboot_passed, 'save_session_passed': boot_passed,
                'shutdown_observed': shutdown_observed, 'saved_disk_sha256': disk_digest,
                'files': files, 'reboot_session_passed': reboot_passed}
    (out / 'notepad-persistence.json').write_text(json.dumps(evidence, indent=2) + '\n')
    return 0 if evidence['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
