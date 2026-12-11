using System;
using System.IO;
using System.Runtime.InteropServices;

class ShellFileInfoProbe {
    [DllImport("shell32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern UIntPtr SHGetFileInfoW(string path, uint attributes, IntPtr output, uint size, uint flags);

    [DllImport("kernel32.dll", ExactSpelling=true)]
    static extern void SetLastError(uint error);

    [DllImport("ole32.dll", ExactSpelling=true)]
    static extern int CoInitialize(IntPtr reserved);

    [DllImport("ole32.dll", ExactSpelling=true)]
    static extern void CoUninitialize();

    static void Query(StreamWriter log, string label, string path, uint attributes, uint flags, uint size, bool hasOutput) {
        int width = IntPtr.Size;
        int length = width == 4 ? 692 : 696;
        IntPtr output = Marshal.AllocHGlobal(length);
        try {
            byte[] bytes = new byte[length];
            for (int i = 0; i < length; ++i) bytes[i] = 0xaa;
            Marshal.Copy(bytes, 0, output, length);
            SetLastError(0x1234);
            UIntPtr result = SHGetFileInfoW(path, attributes, hasOutput ? output : IntPtr.Zero,
                size == UInt32.MaxValue ? (uint)length : size, flags);
            int lastError = Marshal.GetLastWin32Error();
            Marshal.Copy(output, bytes, 0, length);
            log.WriteLine("{0}\t0x{1:x}\t{2}\t{3}", label, result.ToUInt64(), lastError,
                BitConverter.ToString(bytes));
        } finally {
            Marshal.FreeHGlobal(output);
        }
    }

    [STAThread]
    static int Main(string[] arguments) {
        if (arguments.Length != 1) return 1;
        using (StreamWriter log = new StreamWriter(arguments[0], false)) {
            log.AutoFlush = true;
            int hr = CoInitialize(IntPtr.Zero);
            log.WriteLine("begin\t{0}\t0x{1:x8}", IntPtr.Size, hr);
            if (hr < 0) return 2;
            try {
                const string directory = @"C:\Windows";
                const string absent = @"C:\NT61-fileinfo-nonexistent.zzz";
                const uint full = UInt32.MaxValue;
                Query(log, "none-empty", "", 0, 0, full, true);
                Query(log, "none-null", null, 0, 0, full, true);
                Query(log, "none-present", directory, 0, 0, full, true);
                Query(log, "none-absent", absent, 0, 0, full, true);
                Query(log, "none-no-output", directory, 0, 0, full, false);
                Query(log, "none-undersized", directory, 0, 0, 0, true);
                Query(log, "display", directory, 0, 0x200, full, true);
                Query(log, "display-absent", absent, 0, 0x200, full, true);
                Query(log, "display-supplied-attributes", absent, 0x80, 0x210, full, true);
                log.WriteLine("complete");
                return 0;
            } catch (Exception error) {
                log.WriteLine(error);
                return 3;
            } finally {
                CoUninitialize();
            }
        }
    }
}
