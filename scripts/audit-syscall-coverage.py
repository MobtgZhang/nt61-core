#!/usr/bin/env python3
"""Inventory NT6.1 dispatch registrations without claiming behavior compatibility.

Consumes the binary audit produced by audit-win7-syscalls.py. Fails on unknown
names, duplicate registrations, or argument counts inconsistent with the image.
Legacy x64 match arms are inventoried separately from common registrations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]


def inventory(identity, root=ROOT):
    inputs = {}

    def read(relative):
        path = root / relative
        data = path.read_bytes()
        inputs[relative] = hashlib.sha256(data).hexdigest()
        # Comments cannot declare live registrations.
        return re.sub(r'//[^\n]*', '', data.decode())

    # Bind the inventory to implementation sources as well as registration tables.
    for relative in (
        'crates/subsystems/win32k/src/win32k/retired_services.rs',
        'crates/subsystems/win32k/src/win32k/server_metafile.rs',
        'crates/libs/ntdll/src/ntdll/process.rs',
        'crates/libs/ntdll/src/ntdll/atom.rs',
        'crates/libs/ntdll/src/ntdll/ktm.rs',
        'crates/libs/ntdll/src/ntdll/ktm/store.rs',
        'crates/libs/ntdll/src/ntdll/ktm/enlistment.rs',
        'crates/libs/ntdll/src/ntdll/namespace.rs',
        'crates/libs/ntdll/src/ntdll/wall_clock.rs',
        'crates/ntoskrnl/src/se/token.rs',
        'crates/hal/src/hal/common/rtc.rs',
        'crates/hal/src/hal/common/cmos.rs',
        'crates/hal/src/hal/aarch64/rtc.rs',
        'crates/hal/src/hal/riscv64/rtc.rs',
        'crates/hal/src/hal/loongarch64/rtc.rs',
        'crates/libs/ntdll/src/ntdll/luid.rs',
        'crates/libs/ntdll/src/ntdll/uuid.rs',
        'crates/libs/ntdll/src/ntdll/privilege.rs',
        'crates/libs/ntdll/src/ntdll/security.rs',
        'crates/libs/ntdll/src/ntdll/token_duplicate.rs',
        'crates/libs/ntdll/src/ntdll/token_filter.rs',
        'crates/libs/ntdll/src/ntdll/token_privileges.rs',
        'crates/libs/ntdll/src/ntdll/token_information.rs',
        'crates/libs/ntdll/src/ntdll/token_groups.rs',
        'crates/ntoskrnl/src/se/tokenmgmt.rs',
        'crates/ntoskrnl/src/se/tokenmgmt/adjust.rs',
        'crates/libs/ntdll/src/ntdll/access_check.rs',
        'crates/libs/ntdll/src/ntdll/access_check/capture.rs',
        'crates/libs/ntdll/src/ntdll/access_check/evaluate.rs',
        'crates/libs/advapi32/src/advapi32/token_calls.rs',
        'crates/libs/sechost/src/sechost/token.rs',
        'crates/libs/advapi32/src/advapi32/security.rs',
        'crates/libs/ntdll/src/ntdll/section.rs',
        'crates/libs/ntdll/src/ntdll/job.rs',
        'crates/libs/ntdll/src/ntdll/clock.rs',
        'crates/libs/ntdll/src/ntdll/clock_source.rs',
        'crates/ntoskrnl/src/ke/time.rs',
        'crates/ntoskrnl/src/ke/tlb_shootdown.rs',
        'crates/ntoskrnl/src/ke/instruction_shootdown.rs',
        'crates/arch/src/arch/common/instruction_cache.rs',
        'crates/arch/src/arch/x86_64/gdt.rs',
        'crates/arch/src/arch/x86_64/smp.rs',
        'crates/arch/src/arch/x86_64/dispatch.rs',
        'crates/arch/src/arch/aarch64/smp.rs',
        'crates/arch/src/arch/riscv64/smp.rs',
        'crates/arch/src/arch/riscv64/sbi.rs',
        'crates/arch/src/arch/riscv64/tlb.rs',
        'crates/arch/src/arch/loongarch64/smp.rs',
        'crates/arch/src/arch/loongarch64/tlb.rs',
        'crates/arch/src/arch/loongarch64/ipi.rs',
        'crates/arch/src/arch/loongarch64/interrupt.rs',
        'crates/hal/src/hal/aarch64/apic.rs',
        'crates/hal/src/hal/aarch64/gicv2.rs',
        'crates/loader/src/loader/mod.rs',
        'crates/libs/ntdll/src/ntdll/system_services.rs',
        'crates/libs/ntdll/src/ntdll/legacy_services.rs',
        'crates/libs/ntdll/src/ntdll/locale.rs',
        'crates/libs/ntdll/src/ntdll/locale/install_language.rs',
        'crates/libs/ntdll/src/ntdll/registry.rs',
        'crates/libs/ntdll/src/ntdll/registry_install_language.rs',
        'crates/libs/ntdll/src/ntdll/registry_queries.rs',
        'crates/subsystems/win32k/src/win32k/font_services/string_bitmap.rs',
        'crates/libs/ntdll/src/ntdll/virtual_mem.rs',
        'crates/ntoskrnl/src/mm/vas.rs',
        'crates/ntoskrnl/src/mm/user_page_protection.rs',
        'crates/ntoskrnl/src/mm/native_user_protection.rs',
        'crates/ntoskrnl/src/mm/user_mapping_range.rs',
        'crates/ntoskrnl/src/io/mod.rs',
        'crates/ntoskrnl/src/io/completion.rs',
        'crates/ntoskrnl/src/io/request_route.rs',
        'crates/ntoskrnl/src/io/irp_pool_complete.rs',
        'crates/ntoskrnl/src/io/driver_loader.rs',
        'crates/ntoskrnl/src/io/synchronous_request.rs',
        'crates/ntoskrnl/src/io/file_lifecycle.rs',
        'crates/ntoskrnl/src/io/file_device_binding.rs',
        'crates/ntoskrnl/src/io/file_request_lock.rs',
        'crates/ntoskrnl/src/io/device_lifecycle.rs',
        'crates/ntoskrnl/src/io/device_reference.rs',
        'crates/ntoskrnl/src/io/device_stack.rs',
        'crates/ntoskrnl/src/io/device_power_state.rs',
        'crates/ntoskrnl/src/io/target_device.rs',
        'crates/ntoskrnl/src/io/dispatch.rs',
        'crates/ntoskrnl/src/io/power.rs',
        'crates/libs/ntdll/src/ntdll/file/handles.rs',
        'crates/libs/ntdll/src/ntdll/file.rs',
        'crates/libs/ntdll/src/ntdll/file/directory_query.rs',
        'crates/ntoskrnl/src/io/directory_search.rs',
        'crates/fs/src/fs/ntfs/mod.rs',
        'crates/fs/src/fs/ntfs/raw_directory_entry.rs',
        'crates/fs/src/fs/ntfs/upcase.rs',
        'crates/libs/ntdll/src/ntdll/object.rs',
        'crates/libs/ntdll/src/ntdll/object_sync.rs',
        'crates/libs/ntdll/src/ntdll/nt_extended.rs',
        'crates/libs/ntdll/src/ntdll/mod.rs',
        'crates/libs/ntdll/src/ntdll/sync.rs',
        'crates/libs/ntdll/src/ntdll/timer.rs',
        'crates/libs/ntdll/src/ntdll/wait.rs',
        'crates/libs/ntdll/src/ntdll/status.rs',
        'crates/libs/kernel32/src/kernel32/mod.rs',
        'crates/libs/kernel32/src/kernel32/process.rs',
        'crates/libs/kernel32/src/kernel32/handle.rs',
        'crates/libs/kernel32/src/kernel32/thread.rs',
        'crates/libs/kernel32/src/kernel32/time.rs',
        'crates/libs/kernel32/src/kernel32/sleep.rs',
        'crates/libs/kernel32/src/kernel32/sync.rs',
        'crates/libs/kernel32/src/kernel32/sync_ext.rs',
        'crates/ntoskrnl/src/ke/scheduler.rs',
        'crates/ntoskrnl/src/ps/thread.rs',
        'crates/ntoskrnl/src/ps/execution_request.rs',
        'crates/ntoskrnl/src/ps/impersonation.rs',
        'crates/ntoskrnl/src/ps/effective_token.rs',
        'crates/ntoskrnl/src/se/subject_context.rs',
        'crates/ntoskrnl/src/ps/process.rs',
        'crates/arch/src/arch/mod.rs',
        'crates/arch/src/arch/x86_64/idt_stubs.rs',
        'crates/arch/src/arch/x86_64/context_switch.rs',
        'crates/arch/src/arch/common/user_syscall.rs',
        'crates/arch/src/arch/common/syscall_frame.rs',
        'crates/arch/src/arch/aarch64/exception.rs',
        'crates/arch/src/arch/aarch64/trap.rs',
        'crates/arch/src/arch/aarch64/syscall.rs',
        'crates/arch/src/arch/riscv64/idt.rs',
        'crates/arch/src/arch/riscv64/trap.rs',
        'crates/arch/src/arch/riscv64/syscall.rs',
        'crates/arch/src/arch/loongarch64/idt.rs',
        'crates/arch/src/arch/loongarch64/trap.rs',
        'crates/arch/src/arch/loongarch64/syscall.rs',
        'crates/arch/src/arch/common/btl/io.rs',
        'crates/arch/src/arch/common/btl/win32.rs',
        'crates/arch/src/arch/common/btl/win32/catalog.rs',
        'crates/system/common/src/guest_program.rs',
        'crates/subsystems/win32k/src/win32k/syscall.rs',
        'crates/subsystems/win32k/src/win32k/object_queries.rs',
        'crates/subsystems/win32k/src/win32k/object_enumeration.rs',
        'crates/subsystems/win32k/src/win32k/system_colors.rs',
        'crates/subsystems/win32k/src/win32k/window.rs',
        'crates/subsystems/win32k/src/win32k/window/text.rs',
        'crates/subsystems/win32k/src/win32k/window/services.rs',
        'crates/subsystems/win32k/src/win32k/window/placement.rs',
        'crates/subsystems/win32k/src/win32k/window/attributes.rs',
        'crates/subsystems/win32k/src/win32k/window/classes.rs',
        'crates/subsystems/win32k/src/win32k/window/input_context.rs',
        'crates/subsystems/win32k/src/win32k/font_services.rs',
        'crates/subsystems/win32k/src/win32k/font_services/files.rs',
        'crates/subsystems/win32k/src/win32k/font_services/resources.rs',
        'crates/subsystems/win32k/src/win32k/font_services/outline.rs',
        'crates/subsystems/win32k/src/win32k/font_services/drawing.rs',
        'crates/fonts/src/lib.rs',
        'crates/fonts/src/sfnt.rs',
        'crates/subsystems/win32k/src/win32k/clipboard.rs',
        'crates/subsystems/win32k/src/win32k/clipboard/services.rs',
        'crates/subsystems/win32k/src/win32k/region_geometry.rs',
        'crates/subsystems/win32k/src/win32k/region/services.rs',
        'crates/subsystems/win32k/src/win32k/region.rs',
        'crates/subsystems/win32k/src/win32k/clipping.rs',
        'crates/subsystems/win32k/src/win32k/raster.rs',
        'crates/subsystems/win32k/src/win32k/raster/extended.rs',
        'crates/subsystems/win32k/src/win32k/raster/stretch.rs',
        'crates/subsystems/win32k/src/win32k/raster/alpha.rs',
        'crates/subsystems/win32k/src/win32k/raster/mask.rs',
        'crates/subsystems/win32k/src/win32k/raster/parallelogram.rs',
        'crates/subsystems/win32k/src/win32k/raster/dib.rs',
        'crates/subsystems/win32k/src/win32k/raster/pattern.rs',
        'crates/subsystems/win32k/src/win32k/bitmap.rs',
        'crates/subsystems/win32k/src/win32k/bitmap/storage.rs',
        'crates/subsystems/win32k/src/win32k/bitmap/dib.rs',
        'crates/subsystems/win32k/src/win32k/dc.rs',
        'crates/subsystems/win32k/src/win32k/dc/info.rs',
        'crates/subsystems/win32k/src/win32k/dc/mirror.rs',
        'crates/subsystems/win32k/src/win32k/dc/services.rs',
        'crates/subsystems/win32k/src/win32k/dc/bounds.rs',
        'crates/subsystems/win32k/src/win32k/dc/mapping.rs',
        'crates/subsystems/win32k/src/win32k/objects.rs',
        'crates/subsystems/win32k/src/win32k/pen_services.rs',
        'crates/subsystems/win32k/src/win32k/objects/stock.rs',
        'crates/subsystems/win32k/src/win32k/palette.rs',
        'crates/subsystems/win32k/src/win32k/palette/halftone.rs',
        'crates/subsystems/win32k/src/win32k/dc/caps.rs',
        'crates/subsystems/win32k/src/win32k/gdi_ops.rs',
        'crates/subsystems/win32k/src/win32k/surface.rs',
        'crates/subsystems/win32k/src/win32k/transforms.rs',
        'crates/subsystems/win32k/src/win32k/transforms/metafile.rs',
        'crates/subsystems/win32k/src/win32k/selection.rs',
        'crates/subsystems/win32k/src/win32k/path.rs',
        'crates/subsystems/win32k/src/win32k/path/shapes.rs',
        'crates/subsystems/win32k/src/win32k/path/services.rs',
        'crates/subsystems/win32k/src/win32k/polygon.rs',
        'crates/subsystems/win32k/src/win32k/polygon/services.rs',

        'crates/libs/ntdll/src/ntdll/locale.rs',
        'crates/libs/ntdll/src/ntdll/profile_interval.rs',
        'crates/libs/ntdll/src/ntdll/registry_queries.rs',
        'crates/libs/ntdll/src/ntdll/registry.rs',
        'crates/libs/ntdll/src/ntdll/registry_mutation.rs',
        'crates/libs/ntdll/src/ntdll/registry_information.rs',
        'crates/ntoskrnl/src/se/seaccess.rs',
        'crates/libs/ntdll/src/ntdll/security.rs',
        'crates/libs/ntdll/src/ntdll/debug.rs',
        'crates/libs/ntdll/src/ntdll/file/metadata.rs',
        'crates/subsystems/win32k/src/win32k/window/native_state.rs',
        'crates/subsystems/win32k/src/win32k/window/session_services.rs',
        'crates/subsystems/win32k/src/win32k/window/object_services.rs',
        'crates/subsystems/win32k/src/win32k/objects/attributes.rs',
        'crates/subsystems/win32k/src/win32k/dc/pixel_format.rs',
        'crates/subsystems/win32k/src/win32k/font_services/linking.rs',
        'crates/subsystems/win32k/src/win32k/input_services.rs',
        'crates/subsystems/win32k/src/win32k/input_services/history.rs',
        'crates/subsystems/win32k/src/win32k/input_services/keyboard.rs',
        'crates/subsystems/win32k/src/win32k/input_services/layout.rs',
        'crates/libs/user32/src/user32/input.rs',
        'crates/subsystems/win32k/src/win32k/raw_input.rs',
        'crates/subsystems/win32k/src/win32k/display_config.rs',
        'crates/subsystems/win32k/src/win32k/color_space.rs',
        'crates/subsystems/win32k/src/win32k/message.rs',
        'crates/subsystems/win32k/src/win32k/resources.rs',
        'crates/subsystems/win32k/src/win32k/user_state.rs',
        'crates/subsystems/win32k/src/win32k/user_state/menu_services.rs',
        'crates/drivers/src/drivers/keyboard.rs',
        'crates/drivers/src/drivers/mouse.rs',
        'crates/drivers/src/drivers/input/virtio_input.rs',
        'crates/ntoskrnl/src/ke/shadow_ssdt.rs',
        'crates/abi/src/syscall_metadata.rs',
        'crates/tools/src/fs/win32_dlls.rs',
    ):
        read(relative)

    native = {row['name']: row for row in identity['native']}
    gui = {row['name']: row for row in identity['win32k']}
    common = {}
    source = read('crates/ntoskrnl/src/ke/ssdt_common.rs')
    for number, target, count, name in re.findall(
            r'register_syscall\(\s*(0x[\da-fA-F]+),\s*(\w+),\s*(\d+),\s*"([^"]+)"', source):
        if name not in native or native[name]['number'] != int(number, 16):
            raise ValueError(f'Incorrect common service identity: {name}')
        if int(count) != native[name]['arguments'] or name in common:
            raise ValueError(f'Incorrect/duplicate common signature: {name}')
        common[name] = dict(handler=target, arguments=int(count), layer='common')
    portable = read('crates/ntoskrnl/src/ke/ssdt_portable.rs')
    portable_names = set()
    for name, adapter, module, function, indices in re.findall(
            r'\("([^"]+)",\s*(\w+),\s*(\w+)::(\w+),\s*\[([^\]]*)\]\)', portable):
        if name not in native or name in portable_names:
            raise ValueError(f'Unknown/duplicate portable service: {name}')
        portable_names.add(name)
        indices = [int(value.strip()) for value in indices.split(',') if value.strip()]
        count = native[name]['arguments']
        if indices != list(range(count)):
            raise ValueError(f'Incorrect portable argument positions: {name}')
        # init registers portable adapters after the older common adapters.
        common[name] = dict(handler=adapter, target=f'{module}::{function}',
                            arguments=count, layer='portable')
    shadow = {}
    source = read('crates/ntoskrnl/src/ke/shadow_ssdt.rs')
    for name, handler, count in re.findall(
            r'register!\(\s*"([^"]+)",\s*(\w+),\s*(\d+)\s*,?\s*\)', source):
        if name not in gui or name in shadow:
            raise ValueError(f'Unknown/duplicate shadow service: {name}')
        count = int(count)
        exact = gui[name].get('arguments')
        if exact is not None and count != exact:
            raise ValueError(f'Incorrect shadow exact signature: {name}: registered {count}, original {exact}')
        stack = gui[name]['stack_arguments']
        if max(count - 4, 0) != stack:
            raise ValueError(f'Incorrect shadow stack signature: {name}')
        shadow[name] = dict(handler=handler, arguments=count)
    x64 = read('crates/arch/src/arch/x86_64/syscall.rs')
    constants = {name: int(value, 16) for name, value in re.findall(
        r'pub const (NT_\w+): u32 = (0x[\da-fA-F]+);', x64)}
    legacy = {}
    for constant, expression in re.findall(r'nums::(NT_\w+)\s*=>\s*([^\n]+)', x64):
        number = constants.get(constant)
        if number is not None:
            legacy[number] = dict(constant=constant,
                explicit_not_implemented=expression.strip().startswith('not_implemented()'))
    rows = []
    for name, reference in native.items():
        rows.append(dict(name=name, number=reference['number'], x86_number=reference['x86_number'],
            arguments=reference['arguments'], common_registration=common.get(name),
            x64_legacy_case=legacy.get(reference['number']), behavior_verified=False))
    gui_rows = [dict(name=name, number=reference['number'],
        original_arguments=reference.get('arguments'),
        original_stack_arguments=reference['stack_arguments'],
        shadow_registration=shadow.get(name), behavior_verified=False)
        for name, reference in gui.items()]
    return dict(schema_version=1, source_sha256=inputs,
        reference_provenance=identity.get('reference_provenance'),
        binary_sources=identity['sources'],
        x64_only_win32k=identity.get('x64_only_win32k', []),
        x86_only_win32k=identity.get('x86_only_win32k', []),
        counts=dict(native_services=len(rows), common_native_registrations=len(common),
                    win32k_services=len(gui_rows), shadow_registrations=len(shadow)),
        native=rows, win32k=gui_rows,
        limitations=[
            'Static source registration inventory, not execution or semantic coverage.',
            'A registered handler may return unsupported, implement a subset, or still contain defects.',
            'Common registrations are shared by x86_64/aarch64/riscv64/loongarch64; x64 legacy cases are separate.',
            'The BTL guest dispatcher is separate; native registration does not establish guest API support.',
            'Exact GUI arities use original WOW64 stubs when available; otherwise only the original stack count is validated.',
            'behavior_verified=false means no exhaustive Windows differential behavior test is claimed.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--identity', type=Path,
        default=ROOT / 'build/win7-sp1-x64-audit/syscalls/identity.json')
    parser.add_argument('--output', type=Path,
        default=ROOT / 'reports/win7-sp1-syscall-coverage.json')
    options = parser.parse_args()
    identity_bytes = options.identity.read_bytes()
    result = inventory(json.loads(identity_bytes))
    result['identity_sha256'] = hashlib.sha256(identity_bytes).hexdigest()
    options.output.parent.mkdir(parents=True, exist_ok=True)
    options.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result['counts']))


if __name__ == '__main__':
    main()
