using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

class FileSecurityProbe {
    const uint Owner = 1, Group = 2, Dacl = 4, Sacl = 8, Standard = Owner | Group | Dacl;
    const uint ReadControl = 0x20000, WriteDac = 0x40000, WriteOwner = 0x80000, ReadData = 1;
    const uint Sentinel = 0x13579;

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint sharing, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll")] static extern void SetLastError(uint value);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool GetTokenInformation(IntPtr token, int kind, out int value, int capacity, out int needed);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl,
        uint revision, out IntPtr descriptor, out uint size);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool GetFileSecurityW(string path, uint selection, IntPtr descriptor, uint capacity, out uint needed);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool SetFileSecurityW(string path, uint selection, IntPtr descriptor);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool InitializeSecurityDescriptor(IntPtr descriptor, uint revision);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool InitializeAcl(IntPtr acl, uint size, uint revision);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool SetSecurityDescriptorDacl(IntPtr descriptor, bool present, IntPtr acl, bool defaulted);
    [DllImport("ntdll.dll")]
    static extern uint NtQuerySecurityObject(SafeFileHandle handle, uint selection, IntPtr descriptor, uint capacity, out uint needed);
    [DllImport("ntdll.dll")]
    static extern uint NtSetSecurityObject(SafeFileHandle handle, uint selection, IntPtr descriptor);

    static SafeFileHandle Open(string path, uint access, uint sharing) {
        SafeFileHandle handle = CreateFileW(path, access, sharing, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (handle.IsInvalid) {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new System.ComponentModel.Win32Exception(error);
        }
        return handle;
    }

    static string DaclKind(IntPtr result, uint bytes) {
        if (bytes < 20 || (Marshal.ReadInt16(result, 2) & 4) == 0) return "absent";
        int offset = Marshal.ReadInt32(result, 16);
        if (offset == 0) return "null";
        if (offset < 20 || offset > (long)bytes - 8) return "invalid";
        return "aces=" + (ushort)Marshal.ReadInt16(result, offset + 4);
    }

    static void Get(StreamWriter output, string label, string path, SafeFileHandle handle,
        uint selection, IntPtr buffer, uint capacity) {
        uint needed;
        SetLastError(Sentinel);
        bool result = GetFileSecurityW(path, selection, buffer, capacity, out needed);
        int error = Marshal.GetLastWin32Error();
        output.WriteLine("{0}\tGetFileSecurityW\t{1:X8}\t{2}\t{3}\t{4}\t{5}", label, selection,
            result ? 1 : 0, error, needed, result ? DaclKind(buffer, needed) : "-");
        uint status = NtQuerySecurityObject(handle, selection, buffer, capacity, out needed);
        output.WriteLine("{0}\tNtQuerySecurityObject\t{1:X8}\t{2:X8}\t-\t{3}\t{4}", label, selection,
            status, needed, status == 0 ? DaclKind(buffer, needed) : "-");
    }

    static void SetPath(StreamWriter output, string label, string path, uint selection, IntPtr descriptor) {
        SetLastError(Sentinel);
        bool result = SetFileSecurityW(path, selection, descriptor);
        int error = Marshal.GetLastWin32Error();
        output.WriteLine("{0}\tSetFileSecurityW\t{1:X8}\t{2}\t{3}\t-\t-", label, selection, result ? 1 : 0, error);
    }

    static void SetHandle(StreamWriter output, string label, SafeFileHandle handle, uint selection, IntPtr descriptor) {
        uint status = NtSetSecurityObject(handle, selection, descriptor);
        output.WriteLine("{0}\tNtSetSecurityObject\t{1:X8}\t{2:X8}\t-\t-\t-", label, selection, status);
    }

    static void Restore(SafeFileHandle handle, IntPtr descriptor) {
        uint status = NtSetSecurityObject(handle, Dacl, descriptor);
        if (status != 0) throw new InvalidOperationException("restore DACL: " + status.ToString("X8"));
    }

    static void CheckOpen(StreamWriter output, string label, string path, uint access) {
        SetLastError(Sentinel);
        using (SafeFileHandle handle = CreateFileW(path, access, 7, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            int error = Marshal.GetLastWin32Error();
            output.WriteLine("{0}\tCreateFileW\t{1:X8}\t{2}\t{3}\t-\t-", label, access,
                handle.IsInvalid ? 0 : 1, error);
        }
    }

    static void CheckOwnerRights(StreamWriter output, string path, SafeFileHandle owner, IntPtr original) {
        int ownerOffset = Marshal.ReadInt32(original, 4);
        if (ownerOffset < 20) throw new InvalidOperationException("missing file owner");
        SecurityIdentifier fileOwner = new SecurityIdentifier(new IntPtr(original.ToInt64() + ownerOffset));
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent()) {
            output.WriteLine("# owner_matches_user={0} owner_matches_token_owner={1}",
                fileOwner.Equals(identity.User), fileOwner.Equals(identity.Owner));
        }
        string[] labels = {"owner-rights-absent", "owner-rights-allow-read", "owner-rights-deny-dac",
            "owner-rights-inherit-only"};
        string[] descriptors = {"D:", "D:(A;;RC;;;OW)", "D:(D;;WD;;;OW)(A;;RC;;;OW)",
            "D:(D;IO;WD;;;OW)"};
        for (int index = 0; index < labels.Length; index++) {
            IntPtr descriptor;
            uint size;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptors[index], 1, out descriptor, out size))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try {
                SetHandle(output, labels[index], owner, Dacl, descriptor);
                CheckOpen(output, labels[index], path, ReadControl);
                CheckOpen(output, labels[index], path, WriteDac);
                SetPath(output, labels[index], path, Dacl, descriptor);
                SetHandle(output, labels[index] + "-existing", owner, Dacl, descriptor);
            } finally {
                LocalFree(descriptor);
                Restore(owner, original);
            }
        }
    }

    static void Main(string[] args) {
        string root = Path.Combine(Path.GetTempPath(), "nt61-filesec-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        string path = Path.Combine(root, "target.txt"), neighbor = Path.Combine(root, "neighbor.txt");
        string missing = Path.Combine(root, "missing.txt");
        IntPtr original = Marshal.AllocHGlobal(8192), buffer = Marshal.AllocHGlobal(8192);
        IntPtr absolute = Marshal.AllocHGlobal(64), acl = Marshal.AllocHGlobal(8);
        try {
            File.WriteAllText(path, "test");
            File.WriteAllText(neighbor, "neighbor");
            using (StreamWriter output = new StreamWriter(args[0])) {
                output.AutoFlush = true;
                output.WriteLine("# pointer_bytes={0}", IntPtr.Size);
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent()) {
                    int elevation, needed;
                    if (!GetTokenInformation(identity.Token, 18, out elevation, 4, out needed))
                        throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                    output.WriteLine("# elevation_type={0} administrator_enabled={1}", elevation,
                        new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator));
                }
                output.WriteLine("case\tapi\tsecurity_information\tresult\tlast_error\tneeded\tdacl");
                using (SafeFileHandle owner = Open(path, ReadControl | WriteDac | WriteOwner, 7))
                using (SafeFileHandle weak = Open(path, ReadData, 7))
                using (SafeFileHandle adjacent = Open(neighbor, ReadControl, 7)) {
                    uint needed;
                    if (NtQuerySecurityObject(owner, Standard, original, 8192, out needed) != 0 ||
                        !InitializeSecurityDescriptor(absolute, 1) || !InitializeAcl(acl, 8, 2))
                        throw new InvalidOperationException("cannot prepare descriptors");
                    foreach (uint selection in new uint[] {0, Owner, Group, Dacl, Sacl, Standard, 15, 0x100}) {
                        Get(output, "size", path, owner, selection, IntPtr.Zero, 0);
                        Get(output, "short", path, owner, selection, buffer, 19);
                        Get(output, "full", path, owner, selection, buffer, 8192);
                        SetPath(output, "relative", path, selection, original);
                        SetHandle(output, "relative", owner, selection, original);
                        SetHandle(output, "weak", weak, selection, original);
                        Restore(owner, original);
                    }
                    Get(output, "weak", path, weak, Dacl, buffer, 8192);
                    SetPath(output, "missing", missing, Dacl, original);
                    SetPath(output, "null-descriptor", path, Dacl, IntPtr.Zero);
                    SetHandle(output, "null-descriptor", owner, Dacl, IntPtr.Zero);
                    foreach (bool empty in new bool[] {false, true}) {
                        if (!SetSecurityDescriptorDacl(absolute, true, empty ? acl : IntPtr.Zero, false))
                            throw new InvalidOperationException("cannot prepare absolute DACL");
                        string label = empty ? "empty-dacl" : "null-dacl";
                        try {
                            SetPath(output, label, path, Dacl, absolute);
                            Get(output, label, path, owner, Standard, buffer, 8192);
                            Get(output, label + "-neighbor", neighbor, adjacent, Standard, buffer, 8192);
                        } finally { Restore(owner, original); }
                        try {
                            SetHandle(output, label, owner, Dacl, absolute);
                            Get(output, label + "-after-nt-set", path, owner, Standard, buffer, 8192);
                        } finally { Restore(owner, original); }
                    }
                    CheckOwnerRights(output, path, owner, original);
                }
                using (SafeFileHandle exclusive = Open(path, ReadData, 0)) {
                    SetPath(output, "exclusive-open", path, Dacl, original);
                }
                output.WriteLine("complete");
            }
        } finally {
            Marshal.FreeHGlobal(acl);
            Marshal.FreeHGlobal(absolute);
            Marshal.FreeHGlobal(buffer);
            Marshal.FreeHGlobal(original);
            Directory.Delete(root, true);
        }
    }
}
