#!/usr/bin/env python3
"""Generate original-SP1 context-token equality probes without CLR COM calls."""
import base64
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('com_generator', ROOT/'scripts/generate-sp1-com-fixture.py')
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


def render():
    source = r'''using System;
using System.IO;
using System.Diagnostics;
class ContextIdentityProbe {
 static void Main(string[] args) {
  if(args[0]=="make-laa") {
   byte[] pe=File.ReadAllBytes("query32.exe");pe[BitConverter.ToInt32(pe,0x3c)+22]|=0x20;
   File.WriteAllBytes("query32laa.exe",pe);return;
  }
  using(StreamWriter log=new StreamWriter(args[0])) {
   foreach(int mode in new int[]{0,2}) for(int repeat=0;repeat<4;repeat++) {
    byte[] pe=Convert.FromBase64String(IntPtr.Size==8?(mode==0?"MTA64":"STA64"):(mode==0?"MTA32":"STA32"));
    if(args[0].Contains("laa"))pe[BitConverter.ToInt32(pe,0x3c)+22]|=0x20;
    Array.Copy(BitConverter.GetBytes((ulong)2),0,pe,0x200+0x29b8,8);
    Array.Copy(BitConverter.GetBytes((ulong)2),0,pe,0x200+0x29c0,8);
    string exe=Path.GetFullPath(IntPtr.Size==8?"identity64.exe":"identity32.exe");
    File.WriteAllBytes(exe,pe);
    ProcessStartInfo start=new ProcessStartInfo(exe);start.UseShellExecute=false;start.RedirectStandardOutput=true;
    Process child=Process.Start(start);byte[] b=new byte[256];int count=0;
    while(count<b.Length) {int n=child.StandardOutput.BaseStream.Read(b,count,b.Length-count);if(n==0)break;count+=n;}
    child.WaitForExit();if(child.ExitCode!=0 || count!=256)throw new Exception("native probe failed");
    ulong first=BitConverter.ToUInt64(b,2*16+8),second=BitConverter.ToUInt64(b,4*16+8),one=BitConverter.ToUInt64(b,6*16+8);
    ulong worker=BitConverter.ToUInt64(b,12*16+8),main=BitConverter.ToUInt64(b,15*16+8);
    log.WriteLine(mode+"\t"+repeat+"\t"+first+"\t"+second+"\t"+one+"\t"+worker+"\t"+main+"\t"+(worker==main));
   }
   log.WriteLine("complete");
  }
 }
}
'''
    for x64 in (False, True):
        for mode in (0, 2):
            marker=('MTA' if mode==0 else 'STA')+('64' if x64 else '32')
            source=source.replace(marker,base64.b64encode(generator.native(x64,main_mode=mode)).decode())
    return source


if __name__=='__main__':
    (ROOT/'scripts/fixtures/sp1-com-identity.cs').write_text(render())
