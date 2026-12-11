#!/usr/bin/env python3
"""Generate native, unmanifested DPI probes for the isolated SP1 VM.

The CLR is DPI-aware before Main. It only launches these separate native
processes and copies their 56-byte stdout records; it is not the tested caller.
All PE headers, imports and instructions below are generated from source.
"""
import base64
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]


def native(x64):
    base, width = (0x140000000, 8) if x64 else (0x400000, 4)
    data = bytearray(0x2000)
    code = bytearray()
    imports = {}
    va = lambda offset: base + 0x1000 + offset

    def imm(reg, value):
        if x64:
            code.extend(bytes([0x49 if reg >= 8 else 0x48, 0xb8 + reg % 8]))
            code.extend(struct.pack('<Q', value))
        else:
            code.extend(bytes([0xb8 + reg]) + struct.pack('<I', value & 0xffffffff))

    def call(dll, name, args=()):
        for i in (range(len(args)) if x64 else reversed(range(len(args)))):
            arg = args[i]
            reg = [1, 2, 8, 9][i] if x64 and i < 4 else 0
            imm(reg, arg[0] if isinstance(arg, tuple) else arg)
            if isinstance(arg, tuple):
                if x64:
                    code.extend(bytes([0x4d if reg >= 8 else 0x48, 0x8b,
                                       {0: 0, 1: 9, 2: 18, 8: 0, 9: 9}[reg]]))
                else:
                    code.extend(b'\x8b\x00')
            if x64 and i >= 4:
                code.extend(b'\x48\x89\x44\x24' + bytes([i * 8]))
            elif not x64:
                code.append(0x50)
        imports.setdefault(dll, {}).setdefault(name, []).append(len(code))
        code.extend(b'\xff\x15\0\0\0\0')

    def save(offset):
        imm(2, va(offset))
        code.extend(b'\x89\x02')  # Every recorded value is a DWORD.

    def observe(index, setter=False):
        call('kernel32.dll', 'SetLastError', (0x7654,))
        call('user32.dll', 'SetProcessDPIAware' if setter else 'IsProcessDPIAware')
        save(0x1800 + index * 8)
        call('kernel32.dll', 'GetLastError')
        save(0x1804 + index * 8)

    if x64:
        code.extend(bytes.fromhex('4883ec38'))  # Shadow area + 6 args, aligned.
    observe(0)
    call('kernel32.dll', 'CreateThread', (0, 0, va(0x800), 0, 0, 0))
    save(0x1880)
    call('kernel32.dll', 'WaitForSingleObject', ((va(0x1880),), 0xffffffff))
    observe(4)
    observe(5, True)
    observe(6)
    call('kernel32.dll', 'GetStdHandle', (0xfffffff5,))
    # Save the full handle before WriteFile.
    imm(2, va(0x1890))
    code.extend(b'\x48\x89\x02' if x64 else b'\x89\x02')
    call('kernel32.dll', 'WriteFile', ((va(0x1890),), va(0x1800), 56, va(0x18a0), 0))
    call('kernel32.dll', 'ExitProcess', (0,))
    assert len(code) < 0x800
    code.extend(b'\xcc' * (0x800-len(code)))
    if x64:
        code.extend(bytes.fromhex('4883ec28'))
    observe(1)
    observe(2, True)
    observe(3)
    code.extend(bytes.fromhex('31c04883c428c3') if x64 else bytes.fromhex('31c0c20400'))

    def put(offset, value, size=4):
        data[offset:offset+size] = value.to_bytes(size, 'little')
    at = 0x1000 + (len(imports)+1)*20
    for i, (dll, names) in enumerate(imports.items()):
        name_at = at
        encoded = (dll+'\0').encode()
        data[at:at+len(encoded)] = encoded
        at = (at+len(encoded)+7) & ~7
        table = at
        at += (len(names)+1)*width
        iat = at
        at += (len(names)+1)*width
        for j, (name, fixups) in enumerate(names.items()):
            put(table+j*width, 0x1000+at, width)
            put(iat+j*width, 0x1000+at, width)
            encoded = (name+'\0').encode()
            data[at+2:at+2+len(encoded)] = encoded
            at += len(encoded)+2
            at = (at+1) & ~1
            for pc in fixups:
                target = 0x1000+iat+j*width
                operand = target-(0x1000+pc+6) if x64 else base+target
                struct.pack_into('<i' if x64 else '<I', code, pc+2, operand)
        for offset, value in [(0,0x1000+table),(12,0x1000+name_at),(16,0x1000+iat)]:
            put(0x1000+i*20+offset, value)
    assert len(code) < 0x1000 and at < 0x1800
    data[:len(code)] = code
    header = bytearray(0x200)
    def h(offset, value, size=4):
        header[offset:offset+size] = value.to_bytes(size, 'little')
    header[:2] = b'MZ'
    h(0x3c,0x80)
    header[0x80:0x84] = b'PE\0\0'
    h(0x84,0x8664 if x64 else 0x14c,2)
    h(0x86,1,2)
    h(0x94,240 if x64 else 224,2)
    h(0x96,0x23 if x64 else 0x103,2)
    o=0x98
    h(o,0x20b if x64 else 0x10b,2)
    h(o+16,0x1000)
    h(o+(24 if x64 else 28),base,width)
    h(o+32,0x1000)
    h(o+36,0x200)
    h(o+40,6,2)
    h(o+48,6,2)
    h(o+56,0x3000)
    h(o+60,0x200)
    h(o+68,3,2)
    h(o+(108 if x64 else 92),16)
    directory=o+(112 if x64 else 96)
    h(directory+8,0x2000)
    h(directory+12,(len(imports)+1)*20)
    s=o+(240 if x64 else 224)
    header[s:s+5]=b'.text'
    for offset,value in [(8,len(data)),(12,0x1000),(16,len(data)),(20,0x200),(36,0xe0000020)]:
        h(s+offset,value)
    return bytes(header+data)


def render():
    source = '''// Generated by scripts/generate-sp1-dpi-fixture.py; no original Windows bytes.
using System;
using System.IO;
using System.Diagnostics;
class DpiProbe {
    static void Main(string[] args) {
        if(args[0]=="make-laa") {
            byte[] pe=File.ReadAllBytes("query32.exe");
            int coff=BitConverter.ToInt32(pe,0x3c)+22; pe[coff]|=0x20;
            File.WriteAllBytes("query32laa.exe",pe); return;
        }
        byte[] native=Convert.FromBase64String(IntPtr.Size==8 ? "X64" : "X86");
        string exe=Path.GetFullPath(IntPtr.Size==8 ? "dpi64.exe" : "dpi32.exe");
        // Run a fresh native child for the WOW64 LAA case as well.
        if(args[0].Contains("laa"))native[BitConverter.ToInt32(native,0x3c)+22]|=0x20;
        File.WriteAllBytes(exe,native);
        ProcessStartInfo start=new ProcessStartInfo(exe);
        start.UseShellExecute=false;start.RedirectStandardOutput=true;
        Process child=Process.Start(start);
        byte[] bytes=new byte[56];int count=0;
        while(count<bytes.Length) {
            int n=child.StandardOutput.BaseStream.Read(bytes,count,bytes.Length-count);
            if(n==0)break;count+=n;
        }
        child.WaitForExit();
        if(child.ExitCode!=0 || count!=56)throw new Exception("native DPI probe failed: "+child.ExitCode+" bytes "+count);
        string[] labels={"main-before","worker-before","worker-set","worker-after","main-after-worker","main-repeat-set","main-after-repeat"};
        using(StreamWriter log=new StreamWriter(args[0])) {
            for(int i=0;i<7;i++)log.WriteLine(labels[i]+"\\t"+BitConverter.ToUInt32(bytes,i*8)+"\\t"+BitConverter.ToUInt32(bytes,i*8+4));
            log.WriteLine("complete");
        }
    }
}
'''
    source=source.replace('X64',base64.b64encode(native(True)).decode()).replace('X86',base64.b64encode(native(False)).decode())
    return source


def main():
    (ROOT/'scripts/fixtures/sp1-dpi.cs').write_text(render())


if __name__ == '__main__':
    main()
