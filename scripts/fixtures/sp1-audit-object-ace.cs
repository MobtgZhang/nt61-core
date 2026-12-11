// API inputs and observations only; no Windows binary content.
using System;
using System.IO;
using System.Runtime.InteropServices;
class ObjectAceProbe {
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool AddAuditAccessObjectAce(IntPtr acl, uint revision, uint flags,
        uint mask, IntPtr type, IntPtr inheritedType, IntPtr sid, int success, int failure);
    [DllImport("kernel32.dll")] static extern void SetLastError(uint error);
    static void Run(StreamWriter output, string label, uint revision, uint flags,
                    int guids, int capacity, int aclRevision, int sidRevision, int sidCount, int aceCount) {
        IntPtr acl=Marshal.AllocHGlobal(256), sid=Marshal.AllocHGlobal(80), ids=Marshal.AllocHGlobal(32);
        try {
            byte[] data=new byte[256];
            for(int i=0;i<data.Length;i++) data[i]=0xa5;
            data[0]=(byte)aclRevision; data[1]=0; data[2]=(byte)capacity; data[3]=(byte)(capacity>>8);
            data[4]=(byte)aceCount; data[5]=0; data[6]=0; data[7]=0;
            if(label.StartsWith("existing-")) {
                string[] parts=label.Split('-'); int kind=int.Parse(parts[1]), size=int.Parse(parts[2]);
                data[1]=0x12; data[6]=0x34; data[7]=0x56;
                int at=8;
                for(int k=0;k<aceCount;k++) {
                    data[at]=(byte)kind; data[at+1]=0; data[at+2]=(byte)size; data[at+3]=0;
                    if(size>=20) {
                        data[at+4]=0x11; data[at+5]=0x22; data[at+6]=0x33; data[at+7]=0x44;
                        int sidAt=at+8;
                        if(kind==5) { for(int j=8;j<12;j++) data[at+j]=0; sidAt+=4; }
                        data[sidAt]=1; data[sidAt+1]=1;
                        for(int j=2;j<12;j++) data[sidAt+j]=0;
                        data[sidAt+7]=5; data[sidAt+8]=18;
                    }
                    at+=size;
                }
            }
            string initial=BitConverter.ToString(data).Replace("-","").ToLowerInvariant();
            Marshal.Copy(data,0,acl,data.Length);
            byte[] s=new byte[80]; s[0]=(byte)sidRevision; s[1]=(byte)sidCount; s[7]=5; s[8]=18;
            Marshal.Copy(s,0,sid,s.Length);
            byte[] g=new byte[32]; for(int i=0;i<g.Length;i++) g[i]=(byte)(i+1);
            Marshal.Copy(g,0,ids,g.Length);
            int success=1, failure=1;
            if(label.StartsWith("audit-")) { string[] p=label.Split('-'); success=int.Parse(p[1]); failure=int.Parse(p[2]); }
            if(label.StartsWith("aflags-")) { string[] p=label.Split('-'); success=int.Parse(p[2]); failure=int.Parse(p[3]); }
            SetLastError(0x13579);
            bool result=AddAuditAccessObjectAce(acl,revision,flags,0x12345678,
                (guids&1)!=0?ids:IntPtr.Zero,(guids&2)!=0?new IntPtr(ids.ToInt64()+16):IntPtr.Zero,sid,success,failure);
            int error=Marshal.GetLastWin32Error();
            Marshal.Copy(acl,data,0,data.Length);
            output.WriteLine("{0}\t{1}\t{2}\t{3}\t{4}",label,result?1:0,error,BitConverter.ToString(data).Replace("-","").ToLowerInvariant(),initial);
        } finally { Marshal.FreeHGlobal(acl); Marshal.FreeHGlobal(sid); Marshal.FreeHGlobal(ids); }
    }
    static void Main(string[] args) {
        if(args[0]=="make-laa") {
            string exe=System.Reflection.Assembly.GetExecutingAssembly().Location;
            byte[] data=File.ReadAllBytes(exe); data[BitConverter.ToInt32(data,0x3c)+22]|=0x20;
            File.WriteAllBytes(Path.Combine(Path.GetDirectoryName(exe),"query32laa.exe"),data); return;
        }
        using(StreamWriter output=new StreamWriter(args[0])) {
            foreach(int ar in new int[]{2,3,4}) foreach(uint rev in new uint[]{0,1,2,3,4,5,0x104})
                foreach(int g in new int[]{0,1,2,3}) Run(output,"rev-"+ar+"-"+rev+"-"+g,rev,0,g,128,ar,1,1,0);
            foreach(uint flags in new uint[]{1,2,4,8,0x10,0x1f,0x20,0x40,0x80,0xff,0x100,0xffffffff})
                foreach(int g in new int[]{0,1,2,3}) Run(output,"flags-"+flags+"-"+g,4,flags,g,128,4,1,1,0);
            foreach(int capacity in new int[]{8,27,28,31,32,43,44,47,48,59,60,63,64,76})
                foreach(int g in new int[]{0,1,2,3}) Run(output,"size-"+capacity+"-"+g,4,0,g,capacity,4,1,1,0);
            foreach(int sr in new int[]{0,1,2}) foreach(int sc in new int[]{0,1,15,16})
                foreach(int g in new int[]{0,3}) Run(output,"sid-"+sr+"-"+sc+"-"+g,4,0,g,128,4,sr,sc,0);
            foreach(int ar in new int[]{0,1,5,0x104}) foreach(int g in new int[]{0,3})
                Run(output,"acl-"+ar+"-"+g,4,0,g,128,ar,1,1,0);
            Run(output,"corrupt-count",4,0,3,128,4,1,1,1);
            foreach(int kind in new int[]{0,5,254}) foreach(int size in new int[]{0,3,4,5,20,24,120})
                Run(output,"existing-"+kind+"-"+size+"-1",4,0,3,128,4,1,1,1);
            foreach(int kind in new int[]{0,5})
                Run(output,"existing-"+kind+"-24-2",4,0,3,128,4,1,1,2);
            for(int bits=0;bits<16;bits++) foreach(int g in new int[]{0,3})
                Run(output,"precedence-"+bits+"-"+g,(bits&1)!=0?5u:4u,(bits&2)!=0?32u:0u,
                    g,128,(bits&4)!=0?5:4,(bits&8)!=0?0:1,1,0);
            for(int capacity=0;capacity<8;capacity++) foreach(int g in new int[]{0,3})
                Run(output,"short-"+capacity+"-"+g,4,0,g,capacity,4,1,1,0);
            foreach(int success in new int[]{0,1,2,256}) foreach(int failure in new int[]{0,1,2,256})
                foreach(int g in new int[]{0,1,2,3}) Run(output,"audit-"+success+"-"+failure+"-"+g,4,0,g,128,4,1,1,0);
            foreach(uint flags in new uint[]{0x40,0x80,0xc0,0xdf,0x20,0xe0,0x100})
                foreach(int success in new int[]{0,1}) foreach(int failure in new int[]{0,1})
                    foreach(int g in new int[]{0,3}) Run(output,"aflags-"+flags+"-"+success+"-"+failure+"-"+g,4,flags,g,128,4,1,1,0);
            output.WriteLine("complete");
        }
    }
}
