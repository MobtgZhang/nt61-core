using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

class ShellBrowseProbe {
    const int MaxPath = 260;
    const uint BrowseFlags = 0x41;
    const uint Initialized = 1;
    const uint SelectionChanged = 2;
    const uint SetSelectionW = 0x467;
    const uint EnableOk = 0x465;
    const uint Command = 0x111;

    delegate int BrowseCallback(IntPtr window, uint message, IntPtr parameter, IntPtr cookie);

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct BrowseInfo {
        public IntPtr Owner;
        public IntPtr Root;
        public IntPtr DisplayName;
        public string Title;
        public uint Flags;
        public BrowseCallback Callback;
        public IntPtr Cookie;
        public int Image;
    }

    [DllImport("ole32.dll", ExactSpelling=true)]
    static extern int CoInitialize(IntPtr reserved);
    [DllImport("ole32.dll", ExactSpelling=true)]
    static extern void CoUninitialize();
    [DllImport("ole32.dll", ExactSpelling=true)]
    static extern void CoTaskMemFree(IntPtr memory);
    [DllImport("shell32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern IntPtr SHBrowseForFolderW(ref BrowseInfo info);
    [DllImport("shell32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern bool SHGetPathFromIDListW(IntPtr pidl, [Out] StringBuilder path);
    [DllImport("user32.dll", ExactSpelling=true)]
    static extern IntPtr SendMessageW(IntPtr window, uint message, IntPtr word, IntPtr parameter);
    [DllImport("user32.dll", ExactSpelling=true)]
    static extern bool PostMessageW(IntPtr window, uint message, IntPtr word, IntPtr parameter);
    [DllImport("user32.dll")]
    static extern IntPtr GetFocus();
    [DllImport("user32.dll")]
    static extern int GetDlgCtrlID(IntPtr window);

    static string GetPath(IntPtr pidl) {
        StringBuilder path = new StringBuilder(MaxPath);
        return pidl != IntPtr.Zero && SHGetPathFromIDListW(pidl, path) ? path.ToString() : "";
    }

    static bool Run(StreamWriter output, string path, bool confirm, uint flags, int screenshotDelay) {
        string vector = confirm ? "confirm" : "cancel";
        IntPtr expectedCookie = new IntPtr(confirm ? 0x123456 : 0x654321);
        int initialized = 0;
        bool selected = false, cookiesMatch = true, posted = false;
        IntPtr display = Marshal.AllocHGlobal(MaxPath * 2);
        IntPtr selectedPath = Marshal.StringToHGlobalUni(path);
        Timer timeout = null, completion = null;
        bool scheduled = false;
        try {
            Marshal.WriteInt16(display, 0);
            BrowseCallback callback = delegate(IntPtr window, uint message, IntPtr parameter, IntPtr cookie) {
                cookiesMatch &= cookie == expectedCookie;
                string observed = message == SelectionChanged ? GetPath(parameter) : "";
                output.WriteLine("callback\t{0}\t{1}\t0x{2:X}\t{3}", vector, message, cookie.ToInt64(), observed);
                output.Flush();
                if (message == Initialized) {
                    initialized++;
                    output.WriteLine("initial_focus\t0x{0:X}\t{1}", flags, GetDlgCtrlID(GetFocus()));
                    timeout = new Timer(delegate(object state) {
                        PostMessageW(window, Command, new IntPtr(2), IntPtr.Zero);
                    }, null, 5000 + screenshotDelay, Timeout.Infinite);
                    PostMessageW(window, SetSelectionW, new IntPtr(1), selectedPath);
                } else if (message == SelectionChanged) {
                    selected = String.Equals(observed, path, StringComparison.OrdinalIgnoreCase);
                    SendMessageW(window, EnableOk, IntPtr.Zero, new IntPtr(selected ? 1 : 0));
                    if (initialized != 0 && selected && !scheduled) {
                        scheduled = true;
                        if (screenshotDelay != 0) {
                            completion = new Timer(delegate(object state) {
                                posted = PostMessageW(window, Command, new IntPtr(confirm ? 1 : 2), IntPtr.Zero);
                            }, null, screenshotDelay, Timeout.Infinite);
                        } else {
                            posted = PostMessageW(window, Command, new IntPtr(confirm ? 1 : 2), IntPtr.Zero);
                        }
                    }
                }
                return 0;
            };
            BrowseInfo info = new BrowseInfo();
            info.Title = "Select the test directory";
            info.Flags = flags;
            info.DisplayName = display;
            info.Callback = callback;
            info.Cookie = expectedCookie;
            IntPtr pidl = SHBrowseForFolderW(ref info);
            GC.KeepAlive(callback);
            try {
                string result = GetPath(pidl);
                output.WriteLine("result\t{0}\t{1}\t{2}\t{3}\t{4}\t{5}\t{6}", vector,
                    initialized, selected, cookiesMatch, posted, result, Marshal.PtrToStringUni(display));
                output.Flush();
                return initialized == 1 && selected && cookiesMatch && posted && (confirm
                    ? String.Equals(result, path, StringComparison.OrdinalIgnoreCase)
                    : pidl == IntPtr.Zero);
            } finally {
                if (pidl != IntPtr.Zero) CoTaskMemFree(pidl);
            }
        } finally {
            if (timeout != null) timeout.Dispose();
            if (completion != null) completion.Dispose();
            Marshal.FreeHGlobal(selectedPath);
            Marshal.FreeHGlobal(display);
        }
    }

    [STAThread]
    static int Main(string[] arguments) {
        if (arguments.Length != 1 && (arguments.Length != 2 || arguments[1] != "layout")) return 2;
        int status = CoInitialize(IntPtr.Zero);
        if (status < 0) return 3;
        string path = Path.GetDirectoryName(Environment.SystemDirectory);
        try {
            using (StreamWriter output = new StreamWriter(arguments[0], false, Encoding.UTF8)) {
                output.WriteLine("pointer_bits\t{0}\tcom_status\t0x{1:X8}", IntPtr.Size * 8, status);
                if (arguments.Length == 2) {
                    return (Run(output, path, true, 1, 7000) & Run(output, path, true, BrowseFlags | 0x10, 7000)
                        & Run(output, path, true, BrowseFlags | 0x210, 7000)) ? 0 : 4;
                }
                return (Run(output, path, true, BrowseFlags, 0) & Run(output, path, false, BrowseFlags, 0)) ? 0 : 4;
            }
        } finally {
            CoUninitialize();
        }
    }
}
