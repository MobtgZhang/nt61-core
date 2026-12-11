// Diagnostic only: compile with the original SP1 .NET compiler in a disposable
// reference VM. No reference executable or Microsoft code enters NT61 images.
using System;
using System.IO;
using System.Runtime.InteropServices;

class MemoryQuery {
    [DllImport("ntdll.dll", SetLastError=true)] static extern uint NtQueryVirtualMemory(IntPtr process,
        IntPtr address, int informationClass, IntPtr output, UIntPtr length, IntPtr returned);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr VirtualAlloc(
        IntPtr address, UIntPtr length, uint kind, uint protection);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool VirtualFree(
        IntPtr address, UIntPtr length, uint kind);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool VirtualProtect(
        IntPtr address, UIntPtr length, uint protection, out uint old);
    [DllImport("kernel32.dll", SetLastError=true)] static extern UIntPtr VirtualQuery(
        IntPtr address, IntPtr output, UIntPtr length);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool FlushInstructionCache(
        IntPtr process, IntPtr address, UIntPtr length);
    [DllImport("kernel32.dll")] static extern void GetSystemInfo(IntPtr output);
    [DllImport("kernel32.dll")] static extern void GetNativeSystemInfo(IntPtr output);
    [DllImport("kernel32.dll", SetLastError=true)] static extern void SetLastError(uint value);
    [DllImport("kernel32.dll")] static extern uint SetErrorMode(uint value);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] static extern IntPtr GetModuleHandle(string name);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr LoadLibrary(string name);
    static StreamWriter writer;
    static IntPtr output, returned;
    static IntPtr Ptr(ulong n) { return IntPtr.Size==4 ? new IntPtr(unchecked((int)n)) : new IntPtr(unchecked((long)n)); }
    static string Hex(IntPtr p, int size) {
        byte[] bytes = new byte[size]; Marshal.Copy(p, bytes, 0, size);
        return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    }
    static void Reset() {
        for (int i=0; i<80; i++) Marshal.WriteByte(output, i, 0xa5);
        Marshal.WriteInt64(returned, unchecked((long)0xa5a5a5a5a5a5a5a5UL));
        SetLastError(0x7654);
    }
    static void Query(string name, ulong address, long handle, int kind, uint length, int shift) {
        Reset();
        uint status=NtQueryVirtualMemory(new IntPtr(handle), Ptr(address), kind,
            shift < 0 ? IntPtr.Zero : new IntPtr(output.ToInt64()+shift),
            new UIntPtr(length), returned);
        int error=Marshal.GetLastWin32Error();
        writer.WriteLine("query\t"+name+"\t"+address.ToString("x")+"\t"+
            handle+"\t"+kind+"\t"+length+"\t"+shift+"\t"+status.ToString("x8")+
            "\t"+Hex(returned, 8)+"\t"+Hex(output, 80)+"\t"+error);
        writer.Flush();
    }
    static void Q(string name, ulong address) { Query(name,address,-1,0,64,0); }
    static void Require(bool ok, string message) { if (!ok) throw new Exception(message); }
    static void Main(string[] args) {
        if(args.Length==1 && args[0]=="make-laa") {
            byte[] file=File.ReadAllBytes(System.Reflection.Assembly.GetExecutingAssembly().Location);
            int pe=BitConverter.ToInt32(file,0x3c);
            file[pe+22]|=0x20;
            File.WriteAllBytes("query32laa.exe",file);
            return;
        }
        using (writer = new StreamWriter(args[0])) {
            SetErrorMode(0x8001);
            writer.WriteLine("environment\t"+IntPtr.Size+"\t"+Environment.OSVersion);
            output=Marshal.AllocHGlobal(80); returned=Marshal.AllocHGlobal(8);
            GetSystemInfo(output); writer.WriteLine("system\t"+Hex(output,IntPtr.Size==8?48:36));
            GetNativeSystemInfo(output); writer.WriteLine("native-system\t"+Hex(output,IntPtr.Size==8?48:36));
            ulong start=0x30000000;
            IntPtr allocation=VirtualAlloc(Ptr(start),new UIntPtr(0x5000),0x2000,4);
            Require(allocation==Ptr(start),"fixed reservation failed");
            Q("reserve-first",start); Q("reserve-interior",start+0x1001); Q("reserve-last",start+0x4000);
            Require(VirtualAlloc(Ptr(start+0x1000),new UIntPtr(0x2000),0x1000,4)==Ptr(start+0x1000),"commit failed");
            for (int i=0;i<5;i++) Q("commit-"+i,start+(ulong)i*0x1000);
            uint old;
            Require(VirtualProtect(Ptr(start+0x2001),new UIntPtr(1),2,out old),"protect failed");
            for(int i=0;i<5;i++) Q("protect-"+i,start+(ulong)i*0x1000);
            Require(VirtualAlloc(Ptr(start+0x1000),new UIntPtr(0x2000),0x1000,0x40)==Ptr(start+0x1000),"duplicate commit failed");
            Q("duplicate-commit-first",start+0x1000); Q("duplicate-commit-protected",start+0x2000);
            Require(VirtualFree(Ptr(start+0x1000),new UIntPtr(0x1000),0x4000),"decommit failed");
            for(int i=0;i<5;i++) Q("decommit-"+i,start+(ulong)i*0x1000);
            Require(VirtualAlloc(Ptr(start+0x1000),new UIntPtr(0x1000),0x1000,0x40)==Ptr(start+0x1000),"recommit failed");
            Q("recommit",start+0x1000);
            for(uint len=0;len<=64;len++) Query("length-"+len,start+0x1000,-1,0,len,0);
            for(int shift=-1;shift<9;shift++) Query("alignment-"+shift,start+0x1000,-1,0,64,shift);
            foreach(long handle in new long[]{0,0x1234,-2}) Query("handle-"+handle,start,handle,0,64,0);
            foreach(int kind in new int[]{-1,0x100,0x7fffffff}) Query("class-"+kind,start,-1,kind,64,0);
            for(int kind=1;kind<=16;kind++) Query("class-range-"+kind,start,-1,kind,64,0);
            Query("precedence-class-length",start,0,-1,0,-1);
            Query("precedence-handle-length",start,0,0,0,-1);
            Query("precedence-address-output",IntPtr.Size==8?0x80000000000UL:0xffffffffUL,0,0,64,-1);
            foreach(ulong address in new ulong[]{0,1,0xfff,0x10000,0x7ffeffff,0x7fff0000,0xffff0000,0xffffffff})
                Q("address-"+address.ToString("x"),address);
            if(IntPtr.Size==8) foreach(ulong address in new ulong[]{0x7fffffeffff,0x7ffffff0000,0x80000000000,0x100000000000,0x7fffffffffff,0xffffffffffffffff})
                Q("address-"+address.ToString("x"),address);
            IntPtr kernel=GetModuleHandle("kernel32.dll"); Q("kernel-header",unchecked((ulong)kernel.ToInt64()));
            Q("kernel-code",unchecked((ulong)kernel.ToInt64())+0x1000);
            IntPtr gap=LoadLibrary(IntPtr.Size==8?"gap64.dll":"gap32.dll");
            Require(gap!=IntPtr.Zero,"gap DLL failed: "+Marshal.GetLastWin32Error());
            for(int i=0;i<4;i++) Q("image-section-"+i,unchecked((ulong)gap.ToInt64())+(ulong)i*0x1000);
            foreach(uint len in new uint[]{0,27,28,47,48,64}) {
                Reset(); UIntPtr result=VirtualQuery(Ptr(start+0x1000),output,new UIntPtr(len));
                int error=Marshal.GetLastWin32Error();
                writer.WriteLine("wrapper\t"+len+"\t"+result.ToUInt64()+"\t"+error+"\t"+Hex(output,80));
            }
            Require(VirtualFree(allocation,UIntPtr.Zero,0x8000),"release failed");
            Q("released",start);
            foreach(long handle in new long[]{-1,0,0x1234,-2})
                foreach(ulong address in new ulong[]{0,0x30000000,0xffffffff})
                    foreach(uint length in new uint[]{0,1,4096,0xffffffff}) {
                        Reset(); bool result=FlushInstructionCache(new IntPtr(handle),Ptr(address),new UIntPtr(length));
                        int error=Marshal.GetLastWin32Error();
                        writer.WriteLine("flush\t"+handle+"\t"+address.ToString("x")+"\t"+length+"\t"+(result?1:0)+"\t"+error);
                    }
            Marshal.FreeHGlobal(output); Marshal.FreeHGlobal(returned);
            writer.WriteLine("complete");
        }
    }
}
