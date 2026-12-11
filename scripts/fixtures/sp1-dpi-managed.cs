// Runs only on the original SP1 reference, compiled by its CLR v2 compiler.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
class DpiProbe {
    [DllImport("user32.dll", SetLastError=true)] static extern bool IsProcessDPIAware();
    [DllImport("user32.dll", SetLastError=true)] static extern bool SetProcessDPIAware();
    [DllImport("kernel32.dll", SetLastError=true)] static extern void SetLastError(uint error);
    static void Observe(StreamWriter log, string label, bool set) {
        SetLastError(0x7654);
        bool result=set ? SetProcessDPIAware() : IsProcessDPIAware();
        int error=Marshal.GetLastWin32Error();
        log.WriteLine(label+"\t"+(result ? 1 : 0)+"\t"+error);
    }
    static void Main(string[] args) {
        if(args[0]=="make-laa") {
            byte[] pe=File.ReadAllBytes("query32.exe");
            int coff=BitConverter.ToInt32(pe,0x3c)+22; pe[coff]|=0x20;
            File.WriteAllBytes("query32laa.exe",pe); return;
        }
        using(StreamWriter log=new StreamWriter(args[0])) {
            // Resolve P/Invoke stubs before seeding the last-error sentinel.
            IsProcessDPIAware(); SetLastError(0);
            Observe(log,"main-before",false);
            Thread worker=new Thread(delegate() {
                Observe(log,"worker-before",false);
                Observe(log,"worker-set",true);
                Observe(log,"worker-after",false);
            });
            worker.Start(); worker.Join();
            Observe(log,"main-after-worker",false);
            Observe(log,"main-repeat-set",true);
            Observe(log,"main-after-repeat",false);
            log.WriteLine("complete");
        }
    }
}
