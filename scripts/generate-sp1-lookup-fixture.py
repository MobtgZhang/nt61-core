#!/usr/bin/env python3
"""Source-generated AMD64 PE exception table and original-SP1 collector."""
import base64
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]


def native():
    # One writable section allows controlled table mutation after LoadLibrary.
    image = bytearray(0x2200)
    image[:2] = b'MZ'
    def put(at, value, size=4):
        image[at:at+size] = value.to_bytes(size, 'little')
    put(0x3c, 0x80)
    image[0x80:0x84] = b'PE\0\0'
    put(0x84, 0x8664, 2); put(0x86, 1, 2)
    put(0x94, 240, 2); put(0x96, 0x2023, 2)
    o = 0x98
    for at, value, size in [(0,0x20b,2),(24,0x50000000,8),(32,0x1000,4),(36,0x200,4),
                            (40,6,2),(48,6,2),(56,0x3000,4),(60,0x200,4),(68,3,2),(108,16,4)]:
        put(o+at, value, size)
    for index, rva, size in [(0,0x1800,0x90),(3,0x2000,48)]:
        put(o+112+index*8,rva); put(o+116+index*8,size)
    s=o+240
    image[s:s+5]=b'.text'
    for at,value in [(8,0x2000),(12,0x1000),(16,0x2000),(20,0x200),(36,0xe0000020)]:
        put(s+at,value)
    def raw(rva): return rva-0x1000+0x200
    for rva in [0x1100,0x1200,0x1300,0x1400]: image[raw(rva)] = 0xc3
    for index,(start,end,unwind) in enumerate([(0x1100,0x1120,0x2100),(0x1200,0x1220,0x2110),
                                              (0x1300,0x1320,0x2120),(0x1400,0x1420,0x2001)]):
        struct.pack_into('<III',image,raw(0x2000)+index*12,start,end,unwind)
    for rva in [0x2100,0x2110,0x2120]: image[raw(rva)]=1
    for at,value in [(12,0x1860),(16,1),(20,1),(24,1),(28,0x1840),(32,0x1844),(36,0x1848)]:
        put(raw(0x1800)+at,value)
    put(raw(0x1840),0x1100); put(raw(0x1844),0x1870); put(raw(0x1848),0,2)
    image[raw(0x1860):raw(0x1860)+11]=b'lookup.dll\0'
    image[raw(0x1870):raw(0x1870)+8]=b'Fixture\0'
    return bytes(image)


def render():
    return r'''// Generated source-only fixture; no original Windows instructions.
using System;
using System.IO;
using System.Runtime.InteropServices;
class Lookup {
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr LoadLibrary(string name);
    [DllImport("kernel32.dll",SetLastError=true)] static extern void SetLastError(uint value);
    [DllImport("ntdll.dll",SetLastError=true)] static extern IntPtr RtlLookupFunctionEntry(ulong pc, out ulong imageBase, IntPtr history);
    static void Main(string[] args) {
        if(args[0]=="make-laa") {
            byte[] pe=File.ReadAllBytes("query32.exe");pe[BitConverter.ToInt32(pe,0x3c)+22]|=0x20;
            File.WriteAllBytes("query32laa.exe",pe);return;
        }
        using(StreamWriter log=new StreamWriter(args[0])) {
            if(IntPtr.Size==8) {
                File.WriteAllBytes("lookup.dll",Convert.FromBase64String("PAYLOAD"));
                IntPtr module=LoadLibrary(Path.GetFullPath("lookup.dll"));
                if(module==IntPtr.Zero)throw new Exception("LoadLibrary failed "+Marshal.GetLastWin32Error());
                ulong b=(ulong)module.ToInt64();
                long[] offsets={-1,0,0xff,0x1000,0x10ff,0x1100,0x1101,0x111f,0x1120,0x11ff,
                    0x1200,0x121f,0x1220,0x1300,0x131f,0x1320,0x1400,0x141f,0x1420,0x1fff,0x2000,0x2fff,0x3000};
                foreach(long offset in offsets) {
                    ulong found=0xa5a5a5a5a5a5a5a5;SetLastError(0x7654);
                    IntPtr entry=RtlLookupFunctionEntry((ulong)((long)b+offset),out found,IntPtr.Zero);
                    int error=Marshal.GetLastWin32Error();
                    string address=entry==IntPtr.Zero ? "null" : (entry.ToInt64()-(long)b).ToString("x");
                    string owner=found==b ? "image" : found.ToString("x");
                    log.WriteLine(offset.ToString()+"\t"+address+"\t"+owner+"\t"+error);
                }
            }
            log.WriteLine("complete");
        }
    }
}
'''.replace('PAYLOAD', base64.b64encode(native()).decode())


def main():
    (ROOT/'scripts/fixtures/sp1-lookup.cs').write_text(render())


if __name__ == '__main__':
    main()
