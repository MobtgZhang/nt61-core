#!/usr/bin/env python3
"""Generate a DLL export facade and original-SP1 observations from source.

The DLL has no imports, entry point, executable bytes or Windows resources.
Its sparse export table contains both a valid and two unavailable forwards.
"""
import base64
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]


def native(x64):
    image = bytearray(0x400)
    image[:2] = b'MZ'
    def put(at, value, size=4):
        image[at:at+size] = value.to_bytes(size, 'little')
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
    put(o+(24 if x64 else 28), 0x190000000 if x64 else 0x50000000,
        8 if x64 else 4)
    put(o+(108 if x64 else 92), 16)
    directory = o+(112 if x64 else 96)
    put(directory, 0x1000); put(directory+4, 0x200)
    s = o+optional_size
    image[s:s+6] = b'.edata'
    for at, value in [(8, 0x200), (12, 0x1000), (16, 0x200),
                      (20, 0x200), (36, 0x40000040)]:
        put(s+at, value)
    def raw(rva):
        return 0x200+rva-0x1000
    for at, value in [(12, 0x10c0), (16, 7), (20, 4), (24, 3),
                      (28, 0x1040), (32, 0x1050), (36, 0x1060)]:
        put(raw(0x1000)+at, value)
    for i, rva in enumerate([0x1100, 0, 0x1140, 0x1180]):
        put(raw(0x1040)+i*4, rva)
    # Names are sorted, as required by the native PE export-name search.
    for i, (rva, ordinal, name) in enumerate([
            (0x1070, 2, 'BadModule'), (0x1080, 3, 'BadSymbol'),
            (0x1090, 0, 'Good')]):
        put(raw(0x1050)+i*4, rva); put(raw(0x1060)+i*2, ordinal, 2)
        value = name.encode()+b'\0'
        image[raw(rva):raw(rva)+len(value)] = value
    for rva, value in [(0x10c0, 'facade.dll'),
                       (0x1100, 'NTDLL.RtlGetLastWin32Error'),
                       (0x1140, 'nt61missing.DoesNotExist'),
                       (0x1180, 'NTDLL.Nt61MissingExport')]:
        value = value.encode()+b'\0'
        image[raw(rva):raw(rva)+len(value)] = value
    return bytes(image)


def render():
    return r'''// Source-only PE facade; never embeds original Windows code.
using System;
using System.IO;
using System.Runtime.InteropServices;
class Forwarders {
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr LoadLibraryW(string name);
    [DllImport("kernel32.dll",CharSet=CharSet.Ansi,SetLastError=true)] static extern IntPtr GetProcAddress(IntPtr module,string name);
    [DllImport("kernel32.dll",EntryPoint="GetProcAddress",SetLastError=true)] static extern IntPtr GetProcOrdinal(IntPtr module,IntPtr ordinal);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern IntPtr GetModuleHandleW(string name);
    [DllImport("kernel32.dll")] static extern void SetLastError(uint error);
    static void Main(string[] args) {
        if(args[0]=="make-laa") {
            byte[] pe=File.ReadAllBytes("query32.exe");pe[BitConverter.ToInt32(pe,0x3c)+22]|=0x20;
            File.WriteAllBytes("query32laa.exe",pe);return;
        }
        using(StreamWriter log=new StreamWriter(args[0])) {
            File.WriteAllBytes("facade.dll",Convert.FromBase64String(IntPtr.Size==8 ? "PAYLOAD64" : "PAYLOAD32"));
            // Warm CLR P/Invoke resolution before observing native LastError.
            IntPtr ntdll=GetModuleHandleW("ntdll.dll");
            LoadLibraryW("kernel32.dll");
            GetProcAddress(ntdll,"RtlGetLastWin32Error");
            GetProcOrdinal(ntdll,new IntPtr(7));
            Marshal.GetLastWin32Error();
            string path=Path.GetFullPath("facade.dll");
            SetLastError(0x7654);
            IntPtr module=LoadLibraryW(path);
            int error=Marshal.GetLastWin32Error();
            log.WriteLine("load\t"+(module!=IntPtr.Zero ? "present" : "null")+"\t"+error);
            if(module==IntPtr.Zero)throw new Exception("LoadLibrary failed "+error);
            foreach(string name in new string[]{"Good","BadModule","Good","BadSymbol","Missing"}) {
                SetLastError(0x7654);IntPtr p=GetProcAddress(module,name);error=Marshal.GetLastWin32Error();
                log.WriteLine(name+"\t"+(p!=IntPtr.Zero ? "present" : "null")+"\t"+error);
            }
            foreach(int ordinal in new int[]{7,8,9,10,11}) {
                SetLastError(0x7654);IntPtr p=GetProcOrdinal(module,new IntPtr(ordinal));error=Marshal.GetLastWin32Error();
                log.WriteLine("ordinal"+ordinal+"\t"+(p==IntPtr.Zero ? "null" : p==module ? "base" : "present")+"\t"+error);
            }
            log.WriteLine("unavailable-module\t"+(GetModuleHandleW("nt61missing.dll")==IntPtr.Zero ? "absent" : "present"));
            log.WriteLine("complete");
        }
    }
}
'''.replace('PAYLOAD64', base64.b64encode(native(True)).decode()).replace(
        'PAYLOAD32', base64.b64encode(native(False)).decode())


if __name__ == '__main__':
    (ROOT/'scripts/fixtures/sp1-forwarder.cs').write_text(render())
