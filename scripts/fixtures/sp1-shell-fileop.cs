using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

static class ShellFileOperationProbe
{
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct Operation32
    {
        public IntPtr Owner;
        public uint Function;
        public IntPtr Source, Destination;
        public ushort Flags;
        public int Aborted;
        public IntPtr Mapping, Title;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Operation64
    {
        public IntPtr Owner;
        public uint Function;
        public IntPtr Source, Destination;
        public ushort Flags;
        public int Aborted;
        public IntPtr Mapping, Title;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FileInformation
    {
        public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);

    [DllImport("shell32.dll", EntryPoint = "SHFileOperationW", ExactSpelling = true)]
    static extern int Copy32(ref Operation32 operation);

    [DllImport("shell32.dll", EntryPoint = "SHFileOperationW", ExactSpelling = true)]
    static extern int Copy64(ref Operation64 operation);

    static string FileIdentity(string path)
    {
        if (path.IndexOfAny(new char[] { '\0', '*', '?' }) >= 0 || !File.Exists(path))
            return "absent";
        using (FileStream file = new FileStream(path, FileMode.Open, FileAccess.Read,
                                                FileShare.ReadWrite | FileShare.Delete))
        {
            FileInformation info;
            if (!GetFileInformationByHandle(file.SafeFileHandle, out info))
                return "error-" + Marshal.GetLastWin32Error();
            return String.Format("{0:X8}:{1:X8}{2:X8}", info.VolumeSerial, info.IndexHigh, info.IndexLow);
        }
    }

    static void Probe(string name, string source, string destination, ushort flags, string result)
    {
        string sourceBefore = FileIdentity(source);
        string destinationBefore = FileIdentity(result);
        IntPtr from = Marshal.StringToHGlobalUni(source + "\0");
        IntPtr to = Marshal.StringToHGlobalUni(destination + "\0");
        try
        {
            int status, aborted;
            if (IntPtr.Size == 4)
            {
                Operation32 operation = new Operation32();
                operation.Function = 2;
                operation.Source = from;
                operation.Destination = to;
                operation.Flags = flags;
                operation.Aborted = 99;
                status = Copy32(ref operation);
                aborted = operation.Aborted;
            }
            else
            {
                Operation64 operation = new Operation64();
                operation.Function = 2;
                operation.Source = from;
                operation.Destination = to;
                operation.Flags = flags;
                operation.Aborted = 99;
                status = Copy64(ref operation);
                aborted = operation.Aborted;
            }
            Console.WriteLine("{0}\t0x{1:X4}\t0x{2:X8}\t{3}\t{4}\t{5}\t{6}\t{7}", name, flags,
                status, aborted, File.Exists(result) ? File.ReadAllText(result) : "absent",
                sourceBefore, destinationBefore, FileIdentity(result));
        }
        finally
        {
            Marshal.FreeHGlobal(from);
            Marshal.FreeHGlobal(to);
        }
    }

    static void Main()
    {
        string root = Path.Combine(Path.GetTempPath(), "nt61-shell-fileop-" + Guid.NewGuid());
        Directory.CreateDirectory(root);
        const ushort silent = 0x0614;
        string source = Path.Combine(root, "source.txt");
        string output = Path.Combine(root, "output.txt");
        string targetDir = Path.Combine(root, "destination");
        Directory.CreateDirectory(targetDir);
        try
        {
            Console.WriteLine("bitness\t{0}", IntPtr.Size * 8);
            Console.WriteLine("case\tflags\tstatus\taborted\tdestination_contents\tsource_before\tdestination_before\tdestination_after");
            File.WriteAllText(source, "source");
            Probe("new", source, output, silent, output);
            File.WriteAllText(output, "old");
            Probe("overwrite", source, output, silent, output);
            Probe("existing_directory", source, targetDir, silent, Path.Combine(targetDir, "source.txt"));
            Probe("missing_source", Path.Combine(root, "missing.txt"), output, silent, output);
            Probe("same_file", source, source, silent, source);
            File.SetAttributes(output, FileAttributes.ReadOnly);
            Probe("readonly_destination", source, output, silent, output);
            File.SetAttributes(output, FileAttributes.Normal);
            string nested = Path.Combine(root, "newdir\\nested.txt");
            Probe("missing_parent", source, nested, silent, nested);
            Probe("wildcard_files_only", Path.Combine(root, "*.txt"), targetDir, 0x0694,
                Path.Combine(targetDir, "output.txt"));
            Probe("two_sources", source + "\0" + output, targetDir, silent,
                Path.Combine(targetDir, "output.txt"));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
