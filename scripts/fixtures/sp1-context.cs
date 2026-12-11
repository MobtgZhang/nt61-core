// Original-SP1 diagnostic only; source compiled by the reference CLR compiler.
using System;
using System.IO;
using System.Runtime.InteropServices;
class CaptureContext {
    [DllImport("kernel32.dll")] static extern IntPtr VirtualAlloc(IntPtr p, UIntPtr n, uint t, uint prot);
    [DllImport("kernel32.dll")] static extern bool VirtualFree(IntPtr p, UIntPtr n, uint t);
    [DllImport("kernel32.dll")] static extern bool FlushInstructionCache(IntPtr process, IntPtr p, UIntPtr n);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi)] static extern IntPtr GetModuleHandle(string n);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr h, string n);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] delegate void Probe(IntPtr context, IntPtr capture);
    static void Main(string[] args) {
        if(args[0]=="make-laa") {
            byte[] pe=File.ReadAllBytes("query32.exe");
            int coff=BitConverter.ToInt32(pe,0x3c)+22; pe[coff]|=0x20;
            File.WriteAllBytes("query32laa.exe",pe); return;
        }
        IntPtr data=VirtualAlloc(IntPtr.Zero,new UIntPtr(4096),0x3000,4);
        IntPtr code=VirtualAlloc(IntPtr.Zero,new UIntPtr(4096),0x3000,0x40);
        if(data==IntPtr.Zero || code==IntPtr.Zero) throw new Exception("VirtualAlloc failed");
        byte[] prefix=IntPtr.Size==8 ? new byte[]{0x48,0x83,0xec,0x28} :
            new byte[]{0x55,0x8b,0xec,0x8b,0x4d,8,0x8b,0x55,12};
        byte[] suffix=IntPtr.Size==8 ? new byte[]{0xff,0xd2,0x48,0x83,0xc4,0x28,0xc3} :
            new byte[]{0x51,0xff,0xd2,0x8b,0xe5,0x5d,0xc2,8,0};
        IntPtr capture=GetProcAddress(GetModuleHandle("ntdll.dll"),"RtlCaptureContext");
        using(StreamWriter log=new StreamWriter(args[0])) {
            for(int seeded=0;seeded<2;seeded++) {
                byte[] bytes=new byte[1232];for(int i=0;i<bytes.Length;i++)bytes[i]=0xa5;
                Marshal.Copy(bytes,0,data,bytes.Length);
                Marshal.Copy(BitConverter.GetBytes(1.5),0,new IntPtr(data.ToInt64()+0x800),8);
                MemoryStream stream=new MemoryStream();stream.Write(prefix,0,prefix.Length);
                stream.Write(new byte[]{0xdb,0xe3},0,2); // FNINIT
                if(seeded!=0)stream.Write(new byte[]{0xdd,0x81,0,8,0,0},0,6); // FLD qword [context+800]
                stream.Write(suffix,0,suffix.Length);
                byte[] instructions=stream.ToArray();Marshal.Copy(instructions,0,code,instructions.Length);
                if(!FlushInstructionCache(new IntPtr(-1),code,new UIntPtr((uint)instructions.Length)))
                    throw new Exception("FlushInstructionCache failed");
                Probe invoke=(Probe)Marshal.GetDelegateForFunctionPointer(code,typeof(Probe));
                invoke(data,capture);
                Marshal.Copy(data,bytes,0,bytes.Length);
                log.WriteLine("context\t"+seeded+"\t"+data.ToInt64().ToString("x")+"\t"+code.ToInt64().ToString("x")+"\t"+BitConverter.ToString(bytes).Replace("-",""));
            }
            log.WriteLine("complete");
        }
        VirtualFree(code,UIntPtr.Zero,0x8000);VirtualFree(data,UIntPtr.Zero,0x8000);
    }
}
