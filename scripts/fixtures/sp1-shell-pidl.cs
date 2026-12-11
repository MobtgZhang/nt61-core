using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

class ShellPidlProbe {
    const int MaxPath = 260;
    const string Sentinel = "unchanged";

    [DllImport("ole32.dll", ExactSpelling=true)]
    static extern int CoInitialize(IntPtr reserved);
    [DllImport("ole32.dll", ExactSpelling=true)]
    static extern void CoUninitialize();
    [DllImport("ole32.dll", ExactSpelling=true)]
    static extern void CoTaskMemFree(IntPtr memory);
    [DllImport("shell32.dll", ExactSpelling=true)]
    static extern int SHGetSpecialFolderLocation(IntPtr owner, int folder, ref IntPtr pidl);
    [DllImport("shell32.dll", ExactSpelling=true)]
    static extern uint ILGetSize(IntPtr pidl);
    [DllImport("shell32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern bool SHGetPathFromIDListW(IntPtr pidl, [In, Out] StringBuilder path);
    [DllImport("shell32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int SHGetFolderPathW(IntPtr owner, int folder, IntPtr token, uint flags, [In, Out] StringBuilder path);

    static void Record(StreamWriter output, string label, int folder) {
        IntPtr sentinel = new IntPtr(1);
        IntPtr pidl = sentinel;
        int status = SHGetSpecialFolderLocation(IntPtr.Zero, folder, ref pidl);
        string pointer = pidl == IntPtr.Zero ? "null" : pidl == sentinel ? "unchanged" : "non-null";
        string size = "-", converted = "-", path = "-";
        if (status >= 0 && pidl != IntPtr.Zero && pidl != sentinel) {
            try {
                size = ILGetSize(pidl).ToString(CultureInfo.InvariantCulture);
                StringBuilder buffer = new StringBuilder(Sentinel, MaxPath);
                converted = SHGetPathFromIDListW(pidl, buffer).ToString();
                path = buffer.ToString();
            } finally {
                CoTaskMemFree(pidl);
            }
        }
        StringBuilder direct = new StringBuilder(Sentinel, MaxPath);
        int directStatus = SHGetFolderPathW(IntPtr.Zero, folder, IntPtr.Zero, 0, direct);
        output.WriteLine("{0}\t0x{1:X4}\t0x{2:X8}\t{3}\t{4}\t{5}\t{6}\t0x{7:X8}\t{8}",
            label, folder, status, pointer, size, converted, path, directStatus, direct);
        output.Flush();
    }

    [STAThread]
    static int Main(string[] arguments) {
        if (arguments.Length != 1) return 2;
        using (StreamWriter output = new StreamWriter(arguments[0], false, Encoding.UTF8)) {
            int status = CoInitialize(IntPtr.Zero);
            output.WriteLine("pointer_bits\t{0}\tcom_status\t0x{1:X8}", IntPtr.Size * 8, status);
            if (status < 0) return 3;
            try {
                output.WriteLine("vector\tcsidl\tlocation_hr\tpidl_out\tpidl_bytes\tpath_ok\tpath_out\tdirect_hr\tdirect_out");
                Record(output, "desktop_namespace", 0x00);
                Record(output, "programs", 0x02);
                Record(output, "start_menu", 0x0b);
                Record(output, "desktop_directory", 0x10);
                Record(output, "drives_namespace", 0x11);
                Record(output, "common_start_menu", 0x16);
                Record(output, "common_programs", 0x17);
                Record(output, "common_desktop", 0x19);
                Record(output, "roaming_appdata", 0x1a);
                Record(output, "local_appdata", 0x1c);
                Record(output, "common_appdata", 0x23);
                Record(output, "program_files", 0x26);
                Record(output, "profile", 0x28);
                Record(output, "program_files_x86", 0x2a);
                Record(output, "roaming_appdata_create", 0x801a);
                Record(output, "invalid_folder", 0xff);
            } finally {
                CoUninitialize();
            }
        }
        return 0;
    }
}
