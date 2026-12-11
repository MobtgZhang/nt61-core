#!/usr/bin/env python3
"""Generate assertion-bearing PE32/PE32+ desktop integration fixtures.

Only the disposable VM test image receives these programs. They import the
production DLLs; no compiler, host shim, or replacement DLL is used.
"""
import pathlib
import struct
import sys


def fixture(x64):
    base = 0x140000000 if x64 else 0x400000
    width = 8 if x64 else 4
    data = bytearray(0x8000)
    va = lambda offset: base + 0x1000 + offset
    cursor = 0x3000
    imports = {}
    code = bytearray(bytes.fromhex('4881ec88000000') if x64 else b'')

    def put(offset, value, size=4):
        data[offset:offset + size] = (value & ((1 << (size * 8)) - 1)).to_bytes(size, 'little')

    def alloc(size):
        nonlocal cursor
        result = cursor
        cursor = (cursor + size + 7) & ~7
        assert cursor < 0x6000
        return result

    def text(value, wide=True):
        encoded = (value + '\0').encode('utf-16le' if wide else 'ascii')
        at = alloc(len(encoded))
        data[at:at + len(encoded)] = encoded
        return va(at)

    def imm(reg, value):
        if x64:
            code.extend(bytes([0x49 if reg >= 8 else 0x48, 0xb8 + reg % 8]))
            code.extend(struct.pack('<Q', value & 0xffffffffffffffff))
        else:
            code.extend(bytes([0xb8 + reg]) + struct.pack('<I', value & 0xffffffff))

    def call(dll, name, args):
        # A one-tuple is a pointer to a saved pointer-sized result.
        for i in (range(len(args)) if x64 else reversed(range(len(args)))):
            arg = args[i]
            reg = [1, 2, 8, 9][i] if x64 and i < 4 else 0
            imm(reg, arg[0] if isinstance(arg, tuple) else arg)
            if isinstance(arg, tuple):
                if x64:
                    code.extend(bytes([0x4d if reg >= 8 else 0x48, 0x8b,
                                       {0: 0x00, 1: 0x09, 2: 0x12, 8: 0x00, 9: 0x09}[reg]]))
                else:
                    code.extend(b'\x8b\x00')
            if x64 and i >= 4:
                code.extend(b'\x48\x89\x44\x24' + bytes([0x20 + (i - 4) * 8]))
            elif not x64:
                code.append(0x50)
        slots = imports.setdefault(dll, {})
        slots.setdefault(name, []).append(len(code))
        code.extend(b'\xff\x15\0\0\0\0')

    def expect(value=None):
        if value is None:
            code.extend(bytes.fromhex('85c075020f0b'))
        else:
            code.extend(b'\x3d' + struct.pack('<I', value & 0xffffffff) + bytes.fromhex('74020f0b'))

    def save(address):
        imm(2, address)
        code.extend(b'\x48\x89\x02' if x64 else b'\x89\x02')

    root, child, dc, stdout = [va(alloc(width)) for _ in range(4)]
    proc_offset = 0x2800
    # WM_NCCREATE => TRUE; all other messages => zero, using each Windows ABI.
    proc = (bytes.fromhex('31c081fa810000007505b801000000c3') if x64 else
            bytes.fromhex('8b4424083d81000000b8000000007505b801000000c21000'))
    data[proc_offset:proc_offset + len(proc)] = proc
    wc = alloc(80 if x64 else 48)
    put(wc, 80 if x64 else 48)
    put(wc + 8, va(proc_offset), width)
    put(wc + (64 if x64 else 40), text('NT61BridgeFixture'), width)
    call('user32.dll', 'RegisterClassExW', [va(wc)]); expect()
    call('user32.dll', 'CreateWindowExW', [0, text('NT61BridgeFixture'), text('Guest DLL controls'),
         0x10cf0000, 60, 60, 640, 460, 0, 0, 0, 0]); expect(); save(root)
    icc = alloc(8); put(icc, 8); put(icc + 4, 7)
    call('comctl32.dll', 'InitCommonControlsEx', [va(icc)]); expect(1)

    for i, (name, msg, expected) in enumerate([
            ('SysListView32', 0x1004, 1), ('SysTreeView32', 0x1105, 1),
            ('ToolbarWindow32', 0x41e, 1), ('ComboBox', 0x146, 2)]):
        call('user32.dll', 'CreateWindowExW', [0, text(name), 0, 0x50000003,
             12 + (i % 2) * 295, 12 + (i // 2) * 180, 280, 160,
             (root,), 100 + i, 0, 0]); expect(); save(child)
        label = text(['List row', 'Tree root', 'Toolbar action', 'First option'][i])
        if i == 0:
            item = alloc(56 if x64 else 40); put(item, 1)
            put(item + (24 if x64 else 20), label, width)
            call('user32.dll', 'SendMessageW', [(child,), 0x104d, 0, va(item)]); expect(0)
        elif i == 1:
            item = alloc(80 if x64 else 48)
            put(item, 0xffff0000, width); put(item + width, 0xffff0002, width)
            put(item + width * 2, 1)
            put(item + width * 2 + (24 if x64 else 16), label, width)
            call('user32.dll', 'SendMessageW', [(child,), 0x1132, 0, va(item)]); expect()
        elif i == 2:
            item = alloc(32 if x64 else 20); put(item + 4, 77)
            put(item + 8, 4, 1); put(item + (24 if x64 else 16), label, width)
            call('user32.dll', 'SendMessageW', [(child,), 0x444, 1, va(item)]); expect(1)
        else:
            call('user32.dll', 'SendMessageW', [(child,), 0x143, 0, label]); expect(0)
            call('user32.dll', 'SendMessageW', [(child,), 0x143, 0, text('Second option')]); expect(1)
        call('user32.dll', 'SendMessageW', [(child,), msg, 0, 0]); expect(expected)

    # Give QMP time to capture the actual HWND controls before the first modal.
    call('kernel32.dll', 'Sleep', [1800])
    for name, size in [('GetOpenFileNameW', 152 if x64 else 88),
                       ('GetSaveFileNameW', 152 if x64 else 88),
                       ('ChooseFontW', 104 if x64 else 60),
                       ('ChooseColorW', 72 if x64 else 36),
                       ('PrintDlgW', 120 if x64 else 66),
                       ('PageSetupDlgW', 128 if x64 else 84)]:
        p = alloc(size); put(p, size)
        # The root is allocated deterministically as the first HWND, but load
        # the actual CreateWindow result into hWndOwner at runtime.
        imm(0, root); code.extend(b'\x48\x8b\x00' if x64 else b'\x8b\x00')
        save(va(p + (8 if x64 else 4)))
        if name.startswith('Get'):
            put(p + (48 if x64 else 28), va(alloc(512)), width)
            put(p + (56 if x64 else 32), 256)
        elif name == 'ChooseFontW':
            put(p + (24 if x64 else 12), va(alloc(92)), width)
        elif name == 'ChooseColorW':
            put(p + (32 if x64 else 16), va(alloc(64)), width)
        call('comdlg32.dll', name, [va(p)]); expect(0)
        call('comdlg32.dll', 'CommDlgExtendedError', []); expect(0)

    # Obtain a virtual-printer DC without UI, then create and reopen a session job.
    p = alloc(120 if x64 else 66); put(p, 120 if x64 else 66)
    put(p + (40 if x64 else 20), 0x500)
    call('comdlg32.dll', 'PrintDlgW', [va(p)]); expect(1)
    imm(0, va(p + (32 if x64 else 16))); code.extend(b'\x48\x8b\x00' if x64 else b'\x8b\x00'); save(dc)
    doc = alloc(40 if x64 else 20); put(doc, 40 if x64 else 20)
    call('gdi32.dll', 'StartDocW', [(dc,), va(doc)]); expect()
    call('gdi32.dll', 'StartPage', [(dc,)]); expect(1)
    message = 'Guest Win32 print verified'
    call('gdi32.dll', 'TextOutW', [(dc,), 20, 40, text(message), len(message)]); expect(1)
    call('gdi32.dll', 'Rectangle', [(dc,), 10, 10, 300, 100]); expect(1)
    call('gdi32.dll', 'EndPage', [(dc,)]); expect(1)
    call('gdi32.dll', 'EndDoc', [(dc,)]); expect()
    printed, buffer, count = va(alloc(width)), alloc(32), va(alloc(4))
    path = 'C:\\Users\\Administrator\\Documents\\Print-%08d.ps' % (2 if x64 else 1)
    call('kernel32.dll', 'CreateFileW', [text(path), 0x80000000, 7, 0, 3, 0x80, 0]); save(printed)
    call('kernel32.dll', 'ReadFile', [(printed,), va(buffer), 16, count, 0]); expect(1)
    imm(0, va(buffer)); code.extend(b'\x8b\x00'); expect(0x53502125)
    call('kernel32.dll', 'CloseHandle', [(printed,)]); expect(1)
    call('gdi32.dll', 'DeleteDC', [(dc,)]); expect(1)
    call('user32.dll', 'DestroyWindow', [(root,)]); expect(1)
    call('kernel32.dll', 'GetStdHandle', [-11]); save(stdout)
    message = 'guest-dialogs-verified'
    call('kernel32.dll', 'WriteFile', [(stdout,), text(message, False), len(message), va(alloc(4)), 0]); expect(1)
    call('kernel32.dll', 'ExitProcess', [37])
    code.extend(bytes.fromhex('0f0b'))
    assert len(code) < proc_offset

    import_base = 0x6000
    at = import_base + (len(imports) + 1) * 20
    for i, (dll, names) in enumerate(imports.items()):
        name_at = at; encoded = (dll + '\0').encode(); data[at:at + len(encoded)] = encoded; at += len(encoded)
        at = (at + 7) & ~7
        table = at; at += (len(names) + 1) * width
        iat = at; at += (len(names) + 1) * width
        for j, (name, fixups) in enumerate(names.items()):
            put(table + j * width, 0x1000 + at, width)
            put(iat + j * width, 0x1000 + at, width)
            encoded = (name + '\0').encode(); data[at + 2:at + 2 + len(encoded)] = encoded; at += 2 + len(encoded)
            for pc in fixups:
                target = 0x1000 + iat + j * width
                operand = target - (0x1000 + pc + 6) if x64 else base + target
                struct.pack_into('<i' if x64 else '<I', code, pc + 2, operand)
        for off, value in [(0, 0x1000 + table), (12, 0x1000 + name_at), (16, 0x1000 + iat)]:
            put(import_base + i * 20 + off, value)
    assert at < len(data)
    data[:len(code)] = code
    header = bytearray(0x200); header[:2] = b'MZ'; struct.pack_into('<I', header, 0x3c, 0x80); header[0x80:0x84] = b'PE\0\0'
    def h(offset, value, size=4): header[offset:offset + size] = value.to_bytes(size, 'little')
    h(0x84, 0x8664 if x64 else 0x14c, 2); h(0x86, 1, 2); h(0x94, 240 if x64 else 224, 2); h(0x96, 2, 2)
    o = 0x98; h(o, 0x20b if x64 else 0x10b, 2); h(o + 16, 0x1000); h(o + (24 if x64 else 28), base, width)
    h(o + 32, 0x1000); h(o + 36, 0x200); h(o + 56, 0x9000); h(o + 60, 0x200); h(o + 68, 3, 2)
    h(o + (108 if x64 else 92), 16); directory = o + (112 if x64 else 96)
    h(directory + 8, 0x1000 + import_base); h(directory + 12, (len(imports) + 1) * 20)
    s = o + (240 if x64 else 224); header[s:s + 5] = b'.text'; h(s + 8, len(data)); h(s + 12, 0x1000)
    h(s + 16, len(data)); h(s + 20, 0x200); h(s + 36, 0xe0000020)
    return bytes(header + data)


if __name__ == '__main__':
    out = pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
    for x64 in (False, True):
        (out / ('btl64.exe' if x64 else 'btl32.exe')).write_bytes(fixture(x64))
