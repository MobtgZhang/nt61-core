#!/usr/bin/env python3
"""Boot a disposable UEFI image with a real Ring-3 NT syscall fixture.

Replace only the temporary LogonUI image; production staged files are preserved.
This checks selected service behavior, not Windows differential parity.
Requires a completed `make build ARCH=<arch> FORMAT=ntfs` and native binutils.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import struct
import subprocess
import tempfile
import time

from win7_tls import thread_fixture_exited

ROOT = pathlib.Path(__file__).resolve().parents[1]
ARCH_TOOLS = {
    'x86_64': ('x86_64-linux-gnu-', 0x8664),
    'aarch64': ('aarch64-linux-gnu-', 0xaa64),
    'riscv64': ('riscv64-linux-gnu-', 0x5064),
    'loongarch64': ('loongarch64-linux-gnu-', 0x6264),
}


def memory_font_fixture():
    """Use a distinct family so guest assertions cannot pass through fallback."""
    data = bytearray((ROOT / 'crates/fonts/assets/DejaVuSans.ttf').read_bytes())
    tables = struct.unpack_from('>H', data, 4)[0]
    offset = next(struct.unpack_from('>I', data, 12 + i*16 + 8)[0]
                  for i in range(tables) if data[12+i*16:16+i*16] == b'name')
    count, strings = struct.unpack_from('>HH', data, offset+2)
    changed = 0
    for i in range(count):
        platform, _, _, name, size, start = struct.unpack_from('>6H', data, offset+6+i*12)
        if name == 1 and platform in (0, 3) and size == 22:
            location = offset + strings + start
            data[location:location+size] = 'Ring3 Fonts'.encode('utf-16-be')
            changed += 1
    if not changed:
        raise ValueError('Fixture font has no Unicode family record')
    return bytes(data)


def portable_fixture(out, arch, sync_only=False, native_imports=False, missing_import=False,
                     thread_boundary=False, vm_only=False):
    """Compile identical C assertions with a small native syscall trampoline."""
    prefix, machine = ARCH_TOOLS[arch]
    for tool in ('gcc', 'ld', 'objcopy', 'objdump'):
        if not shutil.which(prefix + tool):
            raise RuntimeError(f'Required fixture compiler tool missing: {prefix + tool}')
    source = ROOT / 'scripts/fixtures/native-services'
    flags = ['-O2', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
             '-fno-pie', '-fno-pic', '-fno-asynchronous-unwind-tables',
             '-fno-unwind-tables', '-nostdlib', '-Wall', '-Wextra', '-Werror']
    if sync_only:
        flags += ['-DNATIVE_SYNC_ONLY']
    if vm_only:
        flags += ['-DNATIVE_VM_ONLY']
    if arch == 'x86_64' and (native_imports or thread_boundary):
        flags += ['-mcmodel=large']
    if arch == 'riscv64':
        # Match the project's rv64gc baseline; distro compilers may default
        # to compressed extensions (e.g. Zcb) absent from the target CPU.
        flags += ['-march=rv64gc', '-mabi=lp64d', '-mno-relax', '-msmall-data-limit=0']
    if arch == 'loongarch64':
        # Shipping user images use scalar LA64, without LSX/LASX context.
        flags += ['-march=la64v1.0', '-msimd=none', '-G0']
    fixture_source = ('thread_boundary.c' if thread_boundary else
                      'imports.c' if native_imports else 'services.c')
    services_fixture = not (native_imports or thread_boundary)
    subprocess.run([prefix+'gcc', *flags, '-c', str(source / fixture_source),
                    '-o', str(out / 'services.o')], check=True)
    subprocess.run([prefix+'gcc', *flags, '-c', str(source / f'{arch}.S'),
                    '-o', str(out / 'thunk.o')], check=True)
    additional_objects = []
    if services_fixture:
        (out / 'private-font.ttf').write_bytes(memory_font_fixture())
        font_assembly = out / 'private-font.S'
        font_assembly.write_text('.section .rodata\n.balign 8\n.global private_font\n'
                                 'private_font:\n.incbin "private-font.ttf"\n'
                                 '.global private_font_end\nprivate_font_end:\n')
        subprocess.run([prefix+'gcc', *flags, '-c', font_assembly.name,
                        '-o', 'private-font.o'], cwd=out, check=True)
        additional_objects.append(str(out / 'private-font.o'))
    script = out / 'fixture.ld'
    image_base = 0x400000
    if not services_fixture and arch == 'x86_64':
        image_base = 0x0000_1000_0000_0000
    elif not services_fixture and arch == 'loongarch64':
        image_base = 0x0000_0010_0000_0000
    import_reservation = 'fixture_iat = . + 0x40; . += 0x200;' if native_imports or thread_boundary else ''
    script.write_text('''ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = TEXT_START;
  .text : { *(.text.start) *(.text .text.*) } :text
  . = ALIGN(4096);
  .data : { IMPORT_RESERVATION *(.rodata .rodata.*) *(.data .data.*) *(.sdata .sdata.*)
            *(.bss .bss.*) *(.sbss .sbss.*) *(COMMON) BYTE(0) } :data
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.riscv.attributes) }
}
'''.replace('TEXT_START', hex(image_base + 0x1000)).replace('IMPORT_RESERVATION', import_reservation))
    subprocess.run([prefix+'ld', '-T', str(script), str(out / 'services.o'),
                    str(out / 'thunk.o'), *additional_objects,
                    '-o', str(out / 'fixture.elf')], check=True)
    relocations = subprocess.check_output([prefix+'objdump', '-r', str(out / 'fixture.elf')], text=True)
    if any(line.strip().startswith('000') for line in relocations.splitlines()):
        raise ValueError('Unresolved portable fixture relocation')
    for section, name in (('.text', 'text.bin'), ('.data', 'data.bin')):
        subprocess.run([prefix+'objcopy', '--only-section='+section, '-O', 'binary',
                        str(out / 'fixture.elf'), str(out / name)], check=True)
    code = (out / 'text.bin').read_bytes()
    text_span = (len(code)+0xfff) & ~0xfff
    data = (out / 'data.bin').read_bytes()
    if native_imports or thread_boundary:
        imports = (thread_import_table(0x1000 + text_span) if thread_boundary else
                   native_import_table(0x1000 + text_span, missing_import))
        data = imports + data[0x200:]
    return pe_fixture(code + bytes(text_span-len(code)) + data, text_span, machine,
                      native_imports=native_imports or thread_boundary,
                      image_base=image_base)


def native_import_table(rva, missing_import=False):
    table = bytearray(0x200)
    struct.pack_into('<5I', table, 0, rva+0x80, 0, 0, rva+0xd0, rva+0x40)
    struct.pack_into('<5I', table, 20, rva+0xa0, 0, 0, rva+0x110, rva+0x58)
    struct.pack_into('<3Q', table, 0x80, rva+0xe0, (1 << 63) | 223, 0)
    struct.pack_into('<4Q', table, 0xa0, rva+0x120, (1 << 63) | 459, rva+0x140, 0)
    for offset, text in ((0xd0, b'ntdll.dll\0'),
                         (0xe2, b'NtQueryUnavailable\0' if missing_import else b'NtQuerySystemInformation\0'),
                         (0x110, b'kernel32.dll\0'), (0x122, b'GetCurrentProcess\0'),
                         (0x142, b'Sleep\0')):
        table[offset:offset+len(text)] = text
    return bytes(table)


def thread_import_table(rva):
    table = bytearray(0x200)
    struct.pack_into('<5I', table, 0, rva+0x80, 0, 0, rva+0xc0, rva+0x40)
    table[0xc0:0xcd] = b'kernel32.dll\0'
    offset = 0xe0
    for index, name in enumerate((b'GetLastError', b'SetLastError', b'TlsAlloc', b'TlsFree',
                                  b'TlsGetValue', b'TlsSetValue')):
        struct.pack_into('<Q', table, 0x80+8*index, rva+offset)
        table[offset+2:offset+2+len(name)] = name
        offset = (offset + len(name) + 4) & ~1
    return bytes(table)


def fixture(out, source=None):
    source = source or ROOT / 'scripts/fixtures/native-sync/x86_64.S'
    subprocess.run(['as', '--64', str(source), '-o', str(out / 'fixture.o')], check=True)
    subprocess.run(['objcopy', '--only-section=.text', '-O', 'binary',
                    str(out / 'fixture.o'), str(out / 'text.bin')], check=True)
    text_span = ((out / 'text.bin').stat().st_size + 0xfff) & ~0xfff
    data_rva = 0x1000 + text_span
    subprocess.run(['ld', '-Ttext=0x401000', f'-Tdata={0x400000 + data_rva:#x}', str(out / 'fixture.o'),
                    '-o', str(out / 'fixture.elf')], check=True)
    subprocess.run(['objcopy', '-O', 'binary', str(out / 'fixture.elf'),
                    str(out / 'fixture.bin')], check=True)
    code = (out / 'fixture.bin').read_bytes()
    if len(code) <= text_span:
        raise ValueError('Fixture must have data on a separate writable page')
    # Link local RIP-relative references before placing text/data on separate pages.
    relocations = subprocess.check_output(['objdump', '-r', str(out / 'fixture.elf')], text=True)
    if 'R_X86_64' in relocations:
        raise ValueError('Unresolved fixture relocation')
    return pe_fixture(code, text_span, 0x8664)


def pe_fixture(code, text_span, machine, native_imports=False, image_base=0x400000):
    data_rva = 0x1000 + text_span
    headers = bytearray(0x200)
    headers[:2] = b'MZ'
    struct.pack_into('<I', headers, 0x3c, 0x80)
    headers[0x80:0x84] = b'PE\0\0'
    def put(offset, value, size=4):
        headers[offset:offset+size] = value.to_bytes(size, 'little')
    put(0x84, machine, 2); put(0x86, 2, 2)
    put(0x94, 240, 2); put(0x96, 0x22, 2)
    o = 0x98
    put(o, 0x20b, 2); put(o+16, 0x1000); put(o+24, image_base, 8)
    put(o+32, 0x1000); put(o+36, 0x200)
    put(o+56, (0x1000+len(code)+0xfff) & ~0xfff); put(o+60, 0x200)
    put(o+68, 3, 2); put(o+108, 16)
    if native_imports:
        put(o+120, data_rva); put(o+124, 60)
        put(o+208, data_rva+0x40); put(o+212, 64)
    s = o+240
    headers[s:s+5] = b'.text'
    put(s+8, text_span); put(s+12, 0x1000)
    padded = (len(code)+0x1ff) & ~0x1ff
    put(s+16, text_span); put(s+20, 0x200); put(s+36, 0x60000020)
    s += 40
    headers[s:s+5] = b'.data'
    put(s+8, len(code)-text_span); put(s+12, data_rva)
    put(s+16, padded-text_span); put(s+20, 0x200+text_span); put(s+36, 0xc0000040)
    return bytes(headers) + code + bytes(padded-len(code))


def run(out, timeout, cpus, fixture_name='native-sync', arch='x86_64', staging_root=None,
        sync_only=False, memory_mb=None, reject_import=None, vm_only=False):
    if sync_only and fixture_name != 'native-services':
        raise ValueError('--sync-only requires --fixture native-services')
    if vm_only and (fixture_name != 'native-services' or sync_only):
        raise ValueError('--vm-only requires --fixture native-services without --sync-only')
    if memory_mb is not None and memory_mb <= 0:
        raise ValueError('--memory-mb must be positive')
    native_imports = fixture_name == 'native-imports'
    thread_boundary = fixture_name == 'native-thread'
    portable = fixture_name == 'native-services' or native_imports or thread_boundary
    if arch != 'x86_64' and not portable:
        raise ValueError('Non-x86 fixtures require native-services, native-imports or native-thread')
    if native_imports and arch == 'x86_64':
        raise ValueError('The native imports fixture uses the non-x86 shipping ntdll ABI')
    if reject_import and not native_imports:
        raise ValueError('--reject-import requires --fixture native-imports')
    rejections = {
        'missing': ('invalid or unresolved PE imports',),
        'overlap': ('dependency address range unavailable', 'invalid or missing dependency relocations'),
        'tls': ('invalid native static TLS directory',),
    }.get(reject_import, ())
    foreign_pe = {'machine': (0x8664, 0x20b), 'machine-i386': (0x014c, 0x10b)}.get(reject_import)
    fixture_source = ROOT / f'scripts/fixtures/{fixture_name}/x86_64.S'
    if thread_boundary:
        fixture_source = ROOT / 'scripts/fixtures/native-services/thread_boundary.c'
        marker = '[NATIVE-THREAD]'
        checks = ('basic information layout', 'handle access and lifetime',
                  'unsupported operation fails closed', 'process query access',
                  'token access and lifetime', 'Kernel32 dynamic TLS and last error')
    elif native_imports:
        fixture_source = ROOT / 'scripts/fixtures/native-services/imports.c'
        marker = '[NATIVE-IMPORTS]'
        checks = ('system information by name', 'invalid user pointer rejected', 'NtClose by ordinal',
                  'Kernel32 pseudo-handles', 'Kernel32 finite Sleep', 'private virtual memory lifecycle',
                  'process handle isolation')
    elif fixture_name == 'win32k-gdi':
        marker = '[WIN32K-GDI]'
        checks = ('regions', 'clipping', 'transforms', 'pixels', 'selection',
                  'paths', 'polygons', 'miter', 'dc queries', 'mapping',
                  'bitmap metadata', 'stock objects', 'palettes', 'device caps',
                  'raw devices', 'display config', 'desktop handles')
    elif fixture_name == 'native-registry':
        marker = '[NATIVE-REGISTRY]'
        checks = ('create', 'value layout', 'rename timestamp', 'access deletion')
    elif fixture_name == 'win32k-text':
        marker = '[WIN32K-TEXT]'
        checks = ('long create', 'replace truncate', 'clear destroy')
    elif fixture_name == 'native-services':
        fixture_source = ROOT / 'scripts/fixtures/native-services/services.c'
        marker = '[NATIVE-SERVICES]'
        checks = ('sync delay', 'sync event timeout', 'sync user alert',
                  'sync handle flags', 'sync named access duplicate',
                  'sync timer', 'sync atoms', 'sync luid', 'sync locale profile',
                  'registry read layout', 'registry mutation denial',
                  'registry rejected input', 'text long create',
                  'text replace truncate', 'text clear destroy',
                  'user object layout', 'desktop access', 'station lifetime',
                  'font capture', 'font selection', 'font removal lifetime',
                  'instruction validation', 'instruction execution',
                  'metafile bounds', 'metafile validation', 'halftone palette',
                  'halftone mask palette', 'pen capture query',
                  'pen selection lifetime', 'virtual memory capture', 'virtual memory handle access',
                  'object query layout', 'font description query',
                  'colorspace description query', 'legacy service bodies',
                  'complete connect port',
                  'device object catalog', 'synchronous file completion',
                  'directory query layouts cursor filter',
                  'server metafile roundtrip lifetime', 'server metafile capture validation',
                  'install language publication', 'install language commit',
                  'volatile manager recovery', 'dc device dimensions',
                  'retired gui services', 'retired fullscreen and printer entries',
                  'information dc pixels', 'information dc saved state lifetime')
        if sync_only:
            checks = checks[:9]
        elif vm_only:
            checks = ('instruction validation', 'instruction execution',
                      'virtual memory capture', 'virtual memory handle access')
        elif arch == 'aarch64':
            checks += ('exception state',)
    else:
        marker = '[NATIVE-SYNC]'
        checks = ('delay', 'event timeout', 'timer', 'handle flags',
                  'named access duplicate', 'user alert', 'atoms', 'luid',
                  'locale profile')
    out.mkdir(parents=True, exist_ok=True)
    # A repeated run must not accept PASS from an earlier QEMU process.
    (out / 'serial.log').write_text('')
    (out / 'result.json').unlink(missing_ok=True)
    spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    image = (portable_fixture(out, arch, sync_only, native_imports, reject_import == 'missing',
                              thread_boundary=thread_boundary, vm_only=vm_only)
             if portable else fixture(out, fixture_source))
    (out / 'logonui.exe').write_bytes(image)
    execution = 'native-ring3-syscall'
    if foreign_pe:
        execution = 'staging-machine-rejection'
    elif rejections:
        execution = 'bootstrap-load-rejection'
    result = dict(passed=False, architecture=arch, execution=execution,
                  sync_only=sync_only,
                  fixture_sha256=hashlib.sha256(image).hexdigest(), cpus=cpus,
                  fixture_source_sha256=hashlib.sha256(
                      fixture_source.read_bytes()).hexdigest(),
                  runner_sha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                  limitation='Selected semantic assertions; no Windows differential parity claim.')
    if fixture_name == 'native-services':
        result['fixture_font_sha256'] = hashlib.sha256(memory_font_fixture()).hexdigest()
        result['vm_only'] = vm_only
    if portable:
        result['fixture_thunk_sha256'] = hashlib.sha256(
            (fixture_source.parent / f'{arch}.S').read_bytes()).hexdigest()
    # Image assembly needs more space than the host's /tmp quota may allow.
    # Keep disposable staging beside the results, on the workspace filesystem.
    staging_root = (staging_root or ROOT / 'build' / arch / 'ntfs').resolve()
    result['staging_source'] = str(staging_root)
    source_disk = staging_root / 'images/disk.img'
    if source_disk.is_file():
        with source_disk.open('rb') as disk:
            result['source_disk_sha256'] = hashlib.file_digest(disk, 'sha256').hexdigest()
    with (tempfile.TemporaryDirectory(prefix='image-', dir=out) as directory,
          tempfile.TemporaryDirectory(prefix='nt61-qmp-', dir='/tmp') as monitor_directory):
        staging = pathlib.Path(directory)
        for tree in ('esp', 'system'):
            subprocess.run(['cp', '-a', '--reflink=auto',
                            str(staging_root / tree), str(staging / tree)], check=True)
        # Bind evidence to the copied kernel that will actually be packaged.
        result['staged_kernel_sha256'] = hashlib.sha256(
            (staging / 'system/Windows/System32/ntoskrnl.exe').read_bytes()).hexdigest()
        if thread_boundary:
            result['staged_kernel32_sha256'] = hashlib.sha256(
                (staging / 'system/Windows/System32/kernel32.dll').read_bytes()).hexdigest()
        if native_imports:
            dll = staging / 'system/Windows/System32/ntdll.dll'
            library = bytearray(dll.read_bytes())
            result['source_ntdll_sha256'] = hashlib.sha256(library).hexdigest()
            if foreign_pe:
                pe = struct.unpack_from('<I', library, 0x3c)[0]
                struct.pack_into('<H', library, pe + 4, foreign_pe[0])
                struct.pack_into('<H', library, pe + 24, foreign_pe[1])
            if reject_import == 'overlap':
                pe = struct.unpack_from('<I', library, 0x3c)[0]
                struct.pack_into('<Q', library, pe + 48, struct.unpack_from('<Q', image, 0xb0)[0])
            if reject_import == 'tls':
                optional = struct.unpack_from('<I', library, 0x3c)[0] + 24
                mapped_rva = struct.unpack_from('<I', library, optional + 112)[0]
                if mapped_rva == 0:
                    raise ValueError('TLS rejection fixture needs a mapped DLL data directory')
                struct.pack_into('<II', library, optional + 112 + 9 * 8, mapped_rva, 40)
            if foreign_pe or reject_import in ('overlap', 'tls'):
                dll.write_bytes(library)
            result['staged_ntdll_sha256'] = hashlib.sha256(library).hexdigest()
            result['staged_kernel32_sha256'] = hashlib.sha256(dll.with_name('kernel32.dll').read_bytes()).hexdigest()
        (staging / 'system/Windows/System32/logonui.exe').write_bytes(image)
        staged_bytes = sum(path.stat().st_size for tree in ('esp', 'system')
                           for path in (staging / tree).rglob('*') if path.is_file())
        staged_mb = (staged_bytes + (1 << 20) - 1) >> 20
        size_mb = max(512, ((staged_mb * 5 // 4 + 63) // 64) * 64)
        target_dir = ROOT / os.environ.get('CARGO_TARGET_DIR', 'target')
        build_log = out / 'fixture-build.log'
        with build_log.open('w') as log:
            build = subprocess.run([str(target_dir / 'debug/build-tool'), '--build', 'image',
                                    '--arch', arch, '--source-dir', str(staging),
                                    '--build-dir', str(staging), '--format-flag', 'ntfs',
                                    '--size-mb', str(size_mb)], cwd=ROOT, stdout=log,
                                   stderr=subprocess.STDOUT)
        if foreign_pe:
            foreign_machine, foreign_magic = foreign_pe
            result['staging_diagnostic'] = next((line.strip() for line in
                build_log.read_text(errors='replace').splitlines()
                if 'ntdll.dll: expected PE machine/magic' in line
                and f'found {foreign_machine:#06x}/{foreign_magic:#05x}' in line), None)
            result['passed'] = (build.returncode != 0 and result['staging_diagnostic'] is not None
                                and not (staging / 'images/disk.img').exists())
            (out / 'result.json').write_text(json.dumps(result, indent=2)+'\n')
            print(json.dumps(result, indent=2))
            return result['passed']
        build.check_returncode()
        for firmware in (staging_root / 'images').glob('*.fd'):
            shutil.copyfile(firmware, staging / 'images' / firmware.name)
        qmp_path = pathlib.Path(monitor_directory) / 'qmp.sock'
        command = boot.command_for(arch, out, qmp_path, cpus, gpu='virtio' if arch == 'x86_64' else 'ramfb',
                                   images_dir=staging / 'images')
        if memory_mb is not None:
            command[command.index('-m')+1] = str(memory_mb)
        result['guest_memory'] = command[command.index('-m')+1]
        (out / 'command.json').write_text(json.dumps(command, indent=2)+'\n')
        result['execution_identity'] = boot.execution_identity(command)
        with (staging / 'images/disk.img').open('rb') as disk:
            result['boot_disk_sha256'] = hashlib.file_digest(disk, 'sha256').hexdigest()
        with (out / 'qemu.log').open('w') as log:
            process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
            started = time.monotonic()
            try:
                deadline = started+timeout
                while process.poll() is None and time.monotonic() < deadline:
                    serial = (out / 'serial.log').read_text(errors='replace') if (out / 'serial.log').exists() else ''
                    if f'{marker} FAIL' in serial:
                        result['error'] = 'Guest assertion failed'
                        break
                    if any(fault in serial for fault in (
                            '[USER-FAULT]', '[KERN-FAULT]', '[FAULT] user-mode',
                            '[GP]', '[DF]', '[RAW]cr2=', '[PANIC]', 'panicked at')):
                        result['error'] = 'Guest faulted before assertions completed'
                        break
                    if 'K:native-import: ' in serial and 'PROCESS_INITIALIZATION_FAILED' in serial:
                        diagnostic = next(line for line in serial.splitlines() if line.startswith('K:native-import: '))
                        result['loader_diagnostic'] = diagnostic
                        result['passed'] = bool(diagnostic.removeprefix('K:native-import: ') in rejections
                                                and '[LOGONUI] enter ring3' not in serial)
                        if not result['passed']:
                            result['error'] = 'Unexpected bootstrap image rejection'
                        break
                    if f'{marker} PASS' in serial and (not thread_boundary or thread_fixture_exited(serial)):
                        result['passed'] = not rejections and '[LOGONUI] enter ring3' in serial
                        result['checks'] = [name for name in checks
                                            if f'{marker} {name} passed' in serial]
                        result['passed'] = result['passed'] and len(result['checks']) == len(checks)
                        break
                    time.sleep(.25)
                else:
                    result['error'] = ('Guest exited before assertions completed'
                                       if process.poll() is not None else
                                       'Guest timed out before assertions completed')
            finally:
                # Record the guest outcome before our own cleanup sends SIGTERM.
                result['guest_elapsed_seconds'] = round(time.monotonic()-started, 3)
                result['guest_exit_code_before_cleanup'] = process.poll()
                serial_path = out / 'serial.log'
                serial = serial_path.read_text(errors='replace') if serial_path.exists() else ''
                result['checks'] = [name for name in checks
                                    if f'{marker} {name} passed' in serial]
                result['expected_check_count'] = len(checks)
                # Capture every CPU before terminating a stalled rendezvous.
                # A default register dump may select only a parked boot hart.
                if not result['passed'] and process.poll() is None and qmp_path.exists():
                    monitor = None
                    try:
                        monitor = boot.Qmp(qmp_path)
                        monitor.call('stop')
                        registers = {
                            cpu: monitor.call('human-monitor-command', **{
                                'command-line': 'info registers', 'cpu-index': cpu})
                            for cpu in range(cpus)
                        }
                        (out / 'registers-all.json').write_text(
                            json.dumps(registers, indent=2)+'\n')
                    except (OSError, RuntimeError, ValueError) as error:
                        result['diagnostic_error'] = str(error)
                    finally:
                        if monitor is not None:
                            monitor.close()
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    (out / 'result.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))
    return result['passed']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', choices=('native-sync', 'win32k-gdi', 'native-registry', 'win32k-text',
                                            'native-services', 'native-imports', 'native-thread'), default='native-sync')
    parser.add_argument('--arch', choices=tuple(ARCH_TOOLS), default='x86_64')
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--timeout', type=int, default=180)
    parser.add_argument('--cpus', type=int, default=1)
    parser.add_argument('--sync-only', action='store_true',
                        help='Run only the nine shared native synchronization checks')
    parser.add_argument('--vm-only', action='store_true',
                        help='Run only native virtual-memory and instruction-cache checks')
    parser.add_argument('--reject-import', choices=('machine', 'machine-i386', 'missing', 'overlap', 'tls'),
                        help='Require the staging gate or bootstrap loader to reject this fixture')
    parser.add_argument('--memory-mb', type=int,
                        help='Override the guest RAM size for constrained test hosts')
    parser.add_argument('--staging-root', type=pathlib.Path,
                        help='Read esp/system from an isolated architecture staging directory')
    args = parser.parse_args()
    raise SystemExit(0 if run(args.output.resolve(), args.timeout, args.cpus, args.fixture, args.arch,
                             args.staging_root, args.sync_only, args.memory_mb, args.reject_import,
                             vm_only=args.vm_only) else 1)
