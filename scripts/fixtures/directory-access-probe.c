#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static const struct {
    SECURITY_DESCRIPTOR_RELATIVE descriptor;
    ACL dacl;
} denied = {
    { SECURITY_DESCRIPTOR_REVISION, 0, SE_SELF_RELATIVE | SE_DACL_PRESENT,
      0, 0, 0, sizeof(SECURITY_DESCRIPTOR_RELATIVE) },
    { ACL_REVISION, 0, sizeof(ACL), 0, 0 },
};

#ifdef _WIN64
#define DIRECTORY L"C:\\tests\\acl-directory64"
#else
#define DIRECTORY L"C:\\tests\\acl-directory32"
#endif

void WINAPI probe(void)
{
    WIN32_FIND_DATAW data;
    if (!CreateDirectoryW(DIRECTORY, NULL)) ExitProcess(70);
    HANDLE file = CreateFileW(DIRECTORY L"\\child.txt", GENERIC_WRITE, 0,
                             NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE || !CloseHandle(file)) ExitProcess(71);

    HANDLE search = FindFirstFileW(DIRECTORY L"\\child.*", &data);
    if (search == INVALID_HANDLE_VALUE || !FindClose(search)) ExitProcess(72);
    if (!SetFileSecurityW(DIRECTORY, DACL_SECURITY_INFORMATION,
                          (PSECURITY_DESCRIPTOR)&denied)) ExitProcess(73);

    search = FindFirstFileW(DIRECTORY L"\\child.*", &data);
    if (search != INVALID_HANDLE_VALUE) {
        FindClose(search);
        ExitProcess(74);
    }
    if (GetLastError() != ERROR_ACCESS_DENIED) ExitProcess(75);
    search = FindFirstFileW(L"C:\\tests\\acl-directory*", &data);
    if (search == INVALID_HANDLE_VALUE || !FindClose(search)) ExitProcess(76);
    ExitProcess(37);
}
