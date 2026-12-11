#!/usr/bin/env python3
"""Generate fresh native COM callers; the CLR only launches and records them.

Every byte of the PE is generated here. The original SP1 reference supplies
ole32 at execution time, without exporting any original implementation bytes.
"""
import base64
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
LABELS = ['before', 'first', 'after-first', 'second', 'after-second',
          'release-one', 'after-release-one', 'release-two', 'after-release-two',
          'release-extra', 'after-release-extra', 'worker-first', 'worker-context',
          'worker-release', 'worker-after-release', 'main-after-worker']


def native(x64, main_mode=2):
    base, width = (0x140000000, 8) if x64 else (0x400000, 4)
    data, code, imports = bytearray(0x3000), bytearray(), {}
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

    def save(offset, pointer=False):
        imm(2, va(offset))
        code.extend(b'\x48\x89\x02' if pointer and x64 else b'\x89\x02')

    def observe(index, name, args=()):
        call('kernel32.dll', 'SetLastError', (0x7654,))
        call('ole32.dll', name, args)
        if name == 'CoUninitialize':
            imm(0, 0)  # void result is never interpreted as HRESULT.
        save(0x2800 + index * 16)
        call('kernel32.dll', 'GetLastError')
        save(0x2804 + index * 16)

    def query(index):
        imm(0, 0x12345678)
        save(0x2808 + index * 16, True)
        observe(index, 'CoGetContextToken', (va(0x2808 + index * 16),))

    if x64:
        code.extend(bytes.fromhex('4883ec38'))
    query(0)
    observe(1, 'CoInitializeEx', ((va(0x29b0),), (va(0x29b8),)))
    query(2)
    observe(3, 'CoInitializeEx', (0, (va(0x29c0),)))
    query(4)
    for release, check in [(5, 6), (7, 8), (9, 10)]:
        observe(release, 'CoUninitialize')
        query(check)
    # Keep the main STA active while a fresh worker independently enters MTA.
    call('ole32.dll', 'CoInitializeEx', (0, main_mode))
    call('kernel32.dll', 'CreateThread', (0, 0, va(0x1800), 0, 0, 0))
    save(0x29d0, True)
    call('kernel32.dll', 'WaitForSingleObject', ((va(0x29d0),), 0xffffffff))
    query(15)
    call('ole32.dll', 'CoUninitialize')
    call('kernel32.dll', 'GetStdHandle', (0xfffffff5,))
    save(0x29e0, True)
    call('kernel32.dll', 'WriteFile', ((va(0x29e0),), va(0x2800), 256, va(0x29f0), 0))
    call('kernel32.dll', 'ExitProcess', (0,))
    assert len(code) < 0x1800
    code.extend(b'\xcc' * (0x1800-len(code)))
    if x64:
        code.extend(bytes.fromhex('4883ec28'))
    observe(11, 'CoInitializeEx', (0, 0))
    query(12)
    observe(13, 'CoUninitialize')
    query(14)
    code.extend(bytes.fromhex('31c04883c428c3') if x64 else bytes.fromhex('31c0c20400'))

    def put(offset, value, size=4):
        data[offset:offset+size] = value.to_bytes(size, 'little')
    at = 0x2000 + (len(imports)+1)*20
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
            at = (at+len(encoded)+3) & ~1
            for pc in fixups:
                target = 0x1000+iat+j*width
                operand = target-(0x1000+pc+6) if x64 else base+target
                struct.pack_into('<i' if x64 else '<I', code, pc+2, operand)
        for offset, value in [(0,0x1000+table),(12,0x1000+name_at),(16,0x1000+iat)]:
            put(0x2000+i*20+offset, value)
    assert len(code) < 0x2000 and at < 0x2800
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
    h(o+32,0x1000); h(o+36,0x200)
    h(o+40,6,2); h(o+48,6,2)
    h(o+56,0x4000); h(o+60,0x200); h(o+68,3,2)
    h(o+(108 if x64 else 92),16)
    directory=o+(112 if x64 else 96)
    h(directory+8,0x3000); h(directory+12,(len(imports)+1)*20)
    s=o+(240 if x64 else 224)
    header[s:s+5]=b'.text'
    for offset,value in [(8,len(data)),(12,0x1000),(16,len(data)),(20,0x200),(36,0xe0000020)]:
        h(s+offset,value)
    return bytes(header+data)


def render():
    source = r'''// Generated source only. COM calls run in a fresh native child, not the CLR.
using System;
using System.IO;
using System.Diagnostics;
class ComProbe {
    static void Set(byte[] b, int at, ulong value) { Array.Copy(BitConverter.GetBytes(value),0,b,at,8); }
    static void Main(string[] args) {
        if(args[0]=="make-laa") {
            byte[] pe=File.ReadAllBytes("query32.exe");pe[BitConverter.ToInt32(pe,0x3c)+22]|=0x20;
            File.WriteAllBytes("query32laa.exe",pe);return;
        }
        string[] labels={LABELS};
        using(StreamWriter log=new StreamWriter(args[0])) {
            foreach(ulong reserved in new ulong[]{0,1})
            foreach(ulong first in new ulong[]{0,1,2,3,4,5,6,8,10,12,14,16,0xffffffff,0xdeadbeef00000002})
            foreach(ulong second in new ulong[]{0,2}) {
                if(reserved!=0 && first!=0 && first!=2)continue;
                byte[] pe=Convert.FromBase64String(IntPtr.Size==8?"X64":"X86");
                if(args[0].Contains("laa"))pe[BitConverter.ToInt32(pe,0x3c)+22]|=0x20;
                Set(pe,0x200+0x29b0,reserved);Set(pe,0x200+0x29b8,first);Set(pe,0x200+0x29c0,second);
                string exe=Path.GetFullPath(IntPtr.Size==8?"com64.exe":"com32.exe");
                File.WriteAllBytes(exe,pe);
                ProcessStartInfo start=new ProcessStartInfo(exe);
                start.UseShellExecute=false;start.RedirectStandardOutput=true;
                Process child=Process.Start(start);byte[] bytes=new byte[256];int count=0;
                while(count<bytes.Length) {
                    int n=child.StandardOutput.BaseStream.Read(bytes,count,bytes.Length-count);
                    if(n==0)break;count+=n;
                }
                child.WaitForExit();
                if(child.ExitCode!=0 || count!=256)throw new Exception("native COM probe failed: "+child.ExitCode+" bytes "+count);
                for(int i=0;i<16;i++) {
                    ulong pointer=BitConverter.ToUInt64(bytes,i*16+8);
                    string state=pointer==0x12345678?"unchanged":pointer==0?"null":"context";
                    log.WriteLine(reserved+"\t"+first+"\t"+second+"\t"+labels[i]+"\t"+
                        BitConverter.ToUInt32(bytes,i*16)+"\t"+BitConverter.ToUInt32(bytes,i*16+4)+"\t"+state);
                }
            }
            log.WriteLine("complete");
        }
    }
}
'''
    return source.replace('LABELS', ','.join('"'+label+'"' for label in LABELS)).replace(
        'X64',base64.b64encode(native(True)).decode()).replace('X86',base64.b64encode(native(False)).decode())


if __name__ == '__main__':
    (ROOT/'scripts/fixtures/sp1-com.cs').write_text(render())
