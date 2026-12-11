// Source-generated contexts and unwind records; contains no Windows code.
// Run only in the isolated SP1 reference VM via capture-sp1-memory.py.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Collections.Generic;
class UnwindProbe {
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll")]
    static extern bool VirtualFree(IntPtr address, UIntPtr size, uint type);
    [DllImport("kernel32.dll")]
    static extern bool FlushInstructionCache(IntPtr process, IntPtr address, UIntPtr size);
    [DllImport("ntdll.dll")]
    static extern IntPtr RtlVirtualUnwind(uint kind, ulong image, ulong pc, IntPtr entry,
        IntPtr context, IntPtr handler, IntPtr frame, IntPtr pointers);
    static IntPtr At(IntPtr b, int n) { return new IntPtr(b.ToInt64()+n); }
    static void Q(IntPtr b, int n, ulong v) { Marshal.WriteInt64(b,n,unchecked((long)v)); }
    static ulong Q(IntPtr b, int n) { return unchecked((ulong)Marshal.ReadInt64(b,n)); }
    static void Bytes(IntPtr b, int n, byte[] v) { Marshal.Copy(v,0,At(b,n),v.Length); }
    static void Main(string[] args) {
        if (args[0]=="make-laa") {
            string exe=System.Reflection.Assembly.GetExecutingAssembly().Location;
            byte[] data=File.ReadAllBytes(exe);
            int coff=BitConverter.ToInt32(data,0x3c)+22;
            data[coff]|=0x20;
            File.WriteAllBytes(Path.Combine(Path.GetDirectoryName(exe),"query32laa.exe"),data);
            return;
        }
        using (StreamWriter output=new StreamWriter(args[0])) {
            if (IntPtr.Size==8) {
                foreach (int reg in new int[]{3,5,6,7,12,13,14,15}) {
                    foreach (bool wide in new bool[]{false,true}) {
                        List<byte> code=new List<byte>();
                        code.Add((byte)(reg>=8?0x49:0x48)); code.Add(0x8d);
                        code.Add((byte)((wide?0xa0:0x60)+(reg&7)));
                        if ((reg&7)==4) code.Add(0x24);
                        code.Add(0xf0);
                        if(wide) code.AddRange(new byte[]{0xff,0xff,0xff});
                        int pop=code.Count;
                        if(reg>=8) code.Add(0x41);
                        code.Add((byte)(0x58+(reg&7)));
                        int ret=code.Count; code.Add(0xc3);
                        foreach (int pc in new int[]{0,pop,ret}) {
                            IntPtr b=VirtualAlloc(IntPtr.Zero,(UIntPtr)0x20000,0x3000,0x40);
                            if(b==IntPtr.Zero) throw new Exception("VirtualAlloc failed");
                            try {
                                byte[] context=new byte[1232];
                                for(int i=0;i<context.Length;i++) context[i]=0xa5;
                                Bytes(b,0x3000,context);
                                Marshal.WriteInt32(b,0x3030,0x10000f);
                                ulong sp=(ulong)b.ToInt64()+0x6000;
                                for(int r=0;r<16;r++) Q(b,0x3078+r*8,0x100000000UL+(ulong)r*0x1000);
                                Q(b,0x3098,sp); Q(b,0x3078+reg*8,sp+0x100);
                                Q(b,0x30f8,(ulong)b.ToInt64()+0x1020+(ulong)pc);
                                for(int i=0;i<0x400;i++) Q(b,0x6000+i*8,0x6100000000000000UL+(ulong)i);
                                Bytes(b,0x1020,code.ToArray());
                                Marshal.WriteInt32(b,0x2000,0x1000);
                                Marshal.WriteInt32(b,0x2004,0x1080);
                                Marshal.WriteInt32(b,0x2008,0x2100);
                                Bytes(b,0x2100,new byte[]{1,16,3,(byte)(0x10+reg),9,3,5,0x32,1,(byte)(reg<<4),0,0});
                                FlushInstructionCache(new IntPtr(-1),At(b,0x1000),(UIntPtr)0x100);
                                IntPtr result=RtlVirtualUnwind(0,(ulong)b.ToInt64(),(ulong)b.ToInt64()+0x1020+(ulong)pc,
                                    At(b,0x2000),At(b,0x3000),At(b,0x4000),At(b,0x4010),At(b,0x4200));
                                output.WriteLine("epilog-fpreg-{0}-{1}-{2}\t{3:x}\t{4:x}\t{5:x}\t{6:x}\t{7:x}",
                                    reg,wide?1:0,32+pc,Q(b,0x3098)-sp,Q(b,0x30f8),Q(b,0x3078+reg*8),
                                    Q(b,0x4010)-sp,result.ToInt64());
                            } finally { VirtualFree(b,UIntPtr.Zero,0x8000); }
                        }
                    }
                }
            }
            output.WriteLine("complete");
        }
    }
}
