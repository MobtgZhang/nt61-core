// Source-generated API inputs and observations; no Windows binary content.
using System;
using System.IO;
using System.Runtime.InteropServices;
class MandatoryAceProbe {
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool AddMandatoryAce(IntPtr acl, uint revision, uint flags, uint policy, IntPtr sid);
    [DllImport("kernel32.dll")] static extern void SetLastError(uint error);
    static void Run(StreamWriter output, string label, uint revision, uint flags, uint policy,
                    int capacity, int aclRevision, int sidRevision, int sidCount, int authority, int rid, int kind, int size) {
        IntPtr acl=Marshal.AllocHGlobal(256), sid=Marshal.AllocHGlobal(80);
        try {
            byte[] data=new byte[256]; for(int i=0;i<data.Length;i++) data[i]=0xa5;
            data[0]=(byte)aclRevision; data[1]=0x12; data[2]=(byte)capacity; data[3]=(byte)(capacity>>8);
            data[4]=(byte)(kind>=0?1:0); data[5]=0; data[6]=0x34; data[7]=0x56;
            if(kind>=0) {
                data[8]=(byte)kind; data[9]=0; data[10]=(byte)size; data[11]=0;
                if(size>=20) {
                    for(int j=12;j<8+size;j++) data[j]=0;
                    int at=kind==5?20:16;
                    data[at]=1; data[at+1]=1; data[at+7]=16; data[at+9]=0x20;
                }
            }
            string initial=BitConverter.ToString(data).Replace("-","").ToLowerInvariant();
            Marshal.Copy(data,0,acl,data.Length);
            byte[] s=new byte[80]; s[0]=(byte)sidRevision; s[1]=(byte)sidCount; s[7]=(byte)authority;
            Array.Copy(BitConverter.GetBytes(rid),0,s,8,4); Marshal.Copy(s,0,sid,s.Length);
            SetLastError(0x13579);
            bool result=AddMandatoryAce(acl,revision,flags,policy,sid);
            int error=Marshal.GetLastWin32Error(); Marshal.Copy(acl,data,0,data.Length);
            output.WriteLine("{0}\t{1}\t{2}\t{3}\t{4}\t{5}\t{6}\t{7}\t{8}\t{9}\t{10}\t{11}\t{12}\t{13}\t{14}\t{15}",
                label,revision,flags,policy,capacity,aclRevision&255,sidRevision,sidCount,authority,rid,kind,size,
                result?1:0,error,BitConverter.ToString(data).Replace("-","").ToLowerInvariant(),initial);
        } finally { Marshal.FreeHGlobal(acl); Marshal.FreeHGlobal(sid); }
    }
    static void Main(string[] args) {
        if(args[0]=="make-laa") {
            string exe=System.Reflection.Assembly.GetExecutingAssembly().Location;
            byte[] data=File.ReadAllBytes(exe); data[BitConverter.ToInt32(data,0x3c)+22]|=0x20;
            File.WriteAllBytes(Path.Combine(Path.GetDirectoryName(exe),"query32laa.exe"),data); return;
        }
        using(StreamWriter output=new StreamWriter(args[0])) {
            int id=0;
            foreach(int ar in new int[]{0,1,2,3,4,5}) foreach(uint rev in new uint[]{0,1,2,3,4,5,0x104})
                Run(output,"rev-"+id++,rev,0,1,128,ar,1,1,16,8192,-1,0);
            foreach(uint flags in new uint[]{0,1,2,4,8,16,31,32,64,128,192,223,255,256,0xffffffff})
                foreach(uint policy in new uint[]{0,1,2,4,7,8,0xffffffff})
                    Run(output,"flags-"+id++,4,flags,policy,128,4,1,1,16,8192,-1,0);
            foreach(int capacity in new int[]{0,1,2,3,4,5,6,7,8,19,20,23,24,27,28,29,31,32,128})
                Run(output,"size-"+id++,4,0,1,capacity,4,1,1,16,8192,-1,0);
            foreach(int sr in new int[]{0,1,2}) foreach(int sc in new int[]{0,1,2,15,16})
                foreach(int authority in new int[]{0,5,16,17})
                    Run(output,"sid-"+id++,4,0,1,128,4,sr,sc,authority,8192,-1,0);
            foreach(int rid in new int[]{0,1,4096,8192,12288,16384,20480,65535,-1})
                Run(output,"rid-"+id++,4,0,1,128,4,1,1,16,rid,-1,0);
            foreach(int kind in new int[]{0,5,17,254}) foreach(int size in new int[]{0,3,4,5,20,24,120})
                Run(output,"existing-"+id++,4,0,1,128,4,1,1,16,8192,kind,size);
            for(int bits=0;bits<64;bits++)
                Run(output,"precedence-"+id++,(bits&1)!=0?5u:4u,(bits&2)!=0?32u:0u,(bits&4)!=0?8u:1u,
                    128,(bits&8)!=0?5:4,(bits&16)!=0?0:1,1,(bits&32)!=0?5:16,8192,-1,0);
            output.WriteLine("complete");
        }
    }
}
