#!/usr/bin/env python3
"""Source-generated data-only DLLs for native SP1 loader lifetime observations."""
import base64
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
KINDS = ('leaf', 'root', 'facade', 'badfacade')


def native(x64, kind):
    if kind not in KINDS:
        raise ValueError(kind)
    image = bytearray(0x800)
    image[:2] = b'MZ'
    def put(at, value, size=4):
        image[at:at+size] = value.to_bytes(size, 'little')
    def text(rva, value):
        encoded = value.encode('ascii')+b'\0'
        image[0x200+rva-0x1000:0x200+rva-0x1000+len(encoded)] = encoded
    def rv(rva):
        return 0x200+rva-0x1000
    put(0x3c, 0x80)
    image[0x80:0x84] = b'PE\0\0'
    optional_size = 240 if x64 else 224
    struct.pack_into('<HHIIIHH', image, 0x84, 0x8664 if x64 else 0x14c,
                     1, 0, 0, 0, optional_size, 0x2023 if x64 else 0x2103)
    o = 0x98
    for at, value, size in [(0, 0x20b if x64 else 0x10b, 2),
                            (32, 0x1000, 4), (36, 0x200, 4),
                            (40, 6, 2), (48, 6, 2), (56, 0x2000, 4),
                            (60, 0x200, 4), (68, 3, 2)]:
        put(o+at, value, size)
    put(o+(24 if x64 else 28), 0x50000000+KINDS.index(kind)*0x1000000,
        8 if x64 else 4)
    put(o+(108 if x64 else 92), 16)
    directory = o+(112 if x64 else 96)
    put(directory, 0x1000); put(directory+4, 0x200)
    s = o+optional_size
    image[s:s+6] = b'.rdata'
    for at, value in [(8, 0x600), (12, 0x1000), (16, 0x600),
                      (20, 0x200), (36, 0x40000040)]:
        put(s+at, value)
    for at, value in [(12, 0x10c0), (16, 1), (20, 1), (24, 1),
                      (28, 0x1040), (32, 0x1050), (36, 0x1060)]:
        put(rv(0x1000)+at, value)
    forward = kind in ('facade', 'badfacade')
    put(rv(0x1040), 0x1100 if forward else 0x1300)
    put(rv(0x1050), 0x1070)
    text(0x1070, 'Value'); text(0x10c0, kind+'.dll')
    if forward:
        text(0x1100, 'leaf.Missing' if kind == 'badfacade' else 'leaf.Value')
    put(rv(0x1300), 0x12345678)
    if kind == 'root':
        put(directory+8, 0x1400); put(directory+12, 40)
        for at, value in [(0, 0x1440), (12, 0x14c0), (16, 0x1460)]:
            put(rv(0x1400)+at, value)
        for rva in (0x1440, 0x1460):
            put(rv(rva), 0x1480, 8 if x64 else 4)
        text(0x1482, 'Value'); text(0x14c0, 'leaf.dll')
    return bytes(image)


def render():
    payloads = '\n'.join('            File.WriteAllBytes("'+kind+'.dll",Convert.FromBase64String(IntPtr.Size==8 ? "'+base64.b64encode(native(True, kind)).decode()+'" : "'+base64.b64encode(native(False, kind)).decode()+'"));' for kind in KINDS)
    return r'''// Generated entirely from source: no Windows binary bytes or resources.
using System;
using System.IO;
using System.Runtime.InteropServices;
class Unload {
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr LoadLibraryW(string name);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr GetModuleHandleW(string name);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool GetModuleHandleExW(uint flags,string name,out IntPtr handle);
    [DllImport("kernel32.dll",CharSet=CharSet.Ansi,SetLastError=true)] static extern IntPtr GetProcAddress(IntPtr module,string name);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll")] static extern void SetLastError(uint error);
    [DllImport("kernel32.dll")] static extern UIntPtr VirtualQuery(IntPtr address,byte[] buffer,UIntPtr length);
    static StreamWriter log;
    static void Record(string name,long value,int error) {log.WriteLine(name+"\t"+value+"\t"+error);}
    static IntPtr Load(string name,string dll) {SetLastError(0x7654);IntPtr h=LoadLibraryW(dll);int e=Marshal.GetLastWin32Error();Record(name,h==IntPtr.Zero?0:1,e);return h;}
    static void Free(string name,IntPtr h) {SetLastError(0x7654);bool ok=FreeLibrary(h);int e=Marshal.GetLastWin32Error();Record(name,ok?1:0,e);}
    static void Present(string name,string dll) {SetLastError(0x7654);IntPtr h=GetModuleHandleW(dll);int e=Marshal.GetLastWin32Error();Record(name,h==IntPtr.Zero?0:1,e);}
    static void Proc(string name,IntPtr h) {SetLastError(0x7654);IntPtr p=GetProcAddress(h,"Value");int e=Marshal.GetLastWin32Error();Record(name,p==IntPtr.Zero?0:1,e);}
    static void Main(string[] args) {
        if(args[0]=="make-laa") {byte[] pe=File.ReadAllBytes("query32.exe");pe[BitConverter.ToInt32(pe,0x3c)+22]|=0x20;File.WriteAllBytes("query32laa.exe",pe);return;}
        using(log=new StreamWriter(args[0])) {
            log.AutoFlush=true;
PAYLOADS
            IntPtr warm;
            LoadLibraryW("kernel32.dll");GetModuleHandleW("ntdll.dll");GetModuleHandleExW(2,"kernel32.dll",out warm);
            GetProcAddress(warm,"GetLastError");FreeLibrary(IntPtr.Zero);Marshal.GetLastWin32Error();
            IntPtr leaf=Load("load1","leaf.dll");Load("load2","leaf.dll");
            SetLastError(0x7654);bool acquired=GetModuleHandleExW(0,"leaf.dll",out warm);int e=Marshal.GetLastWin32Error();Record("acquire",acquired?1:0,e);
            Free("free1",leaf);Free("free2",leaf);Present("after2","leaf.dll");
            Free("free3",leaf);Present("after3","leaf.dll");
            byte[] mbi=new byte[IntPtr.Size==8?48:28];VirtualQuery(leaf,mbi,new UIntPtr((uint)mbi.Length));Record("unmapped-state",BitConverter.ToUInt32(mbi,IntPtr.Size==8?32:16),0);
            Free("stale",leaf);
            IntPtr root=Load("root-load","root.dll");Present("root-leaf","leaf.dll");
            leaf=Load("leaf-explicit","leaf.dll");Free("root-free",root);Present("root-gone","root.dll");Present("leaf-retained","leaf.dll");
            Free("leaf-free",leaf);Present("leaf-gone","leaf.dll");
            IntPtr facade=Load("facade-load","facade.dll");Present("before-forward","leaf.dll");Proc("forward",facade);Present("after-forward","leaf.dll");
            Free("facade-free",facade);Present("forward-leaf-gone","leaf.dll");
            IntPtr bad=Load("bad-load","badfacade.dll");Proc("bad-forward",bad);Present("bad-leaf","leaf.dll");Free("bad-free",bad);Present("bad-leaf-after","leaf.dll");
            root=Load("shared-root","root.dll");facade=Load("shared-facade","facade.dll");Proc("shared-forward",facade);
            Free("shared-root-free",root);Present("shared-leaf","leaf.dll");Free("shared-facade-free",facade);Present("shared-leaf-gone","leaf.dll");
            leaf=Load("pin-load","leaf.dll");SetLastError(0x7654);bool pinned=GetModuleHandleExW(1,"leaf.dll",out warm);e=Marshal.GetLastWin32Error();Record("pin",pinned?1:0,e);
            Free("pin-free1",leaf);Free("pin-free2",leaf);Present("pin-present","leaf.dll");
            Free("null",IntPtr.Zero);Free("invalid",new IntPtr(unchecked((int)0xdead0000)));
            log.WriteLine("complete");
        }
    }
}
'''.replace('PAYLOADS', payloads)


if __name__ == '__main__':
    (ROOT/'scripts/fixtures/sp1-unload.cs').write_text(render())
