#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

static void fill(SHFILEINFOW *info) {
    volatile unsigned char *bytes = (volatile unsigned char *)info;
    for (unsigned offset = 0; offset < sizeof(*info); ++offset) bytes[offset] = 0xaa;
}

static int unchanged(const SHFILEINFOW *info) {
    const unsigned char *bytes = (const unsigned char *)info;
    for (unsigned offset = 0; offset < sizeof(*info); ++offset) {
        if (bytes[offset] != 0xaa) return 0;
    }
    return 1;
}

static int initialized(const SHFILEINFOW *info, DWORD attributes, const WCHAR *name) {
    if (info->hIcon || (unsigned)info->iIcon != 0xaaaaaaaa || info->dwAttributes != attributes ||
        info->szTypeName[0] || info->szTypeName[1] != 0xaaaa) return 0;
    unsigned index = 0;
    do {
        if (info->szDisplayName[index] != name[index]) return 0;
    } while (name[index++]);
    return info->szDisplayName[index] == 0xaaaa;
}

void WINAPI probe(void) {
    SHFILEINFOW info;
    static const WCHAR present[] = L"C:\\Windows";
    static const WCHAR absent[] = L"C:\\NT61-fileinfo-nonexistent.zzz";
    fill(&info);
    if (!SHGetFileInfoW(present, 0, &info, sizeof(info), 0) ||
        !initialized(&info, 0xaaaaaaaa, L"")) ExitProcess(1);
    fill(&info);
    if (SHGetFileInfoW(absent, 0, &info, sizeof(info), 0) || GetLastError() != ERROR_FILE_NOT_FOUND ||
        !initialized(&info, 0xaaaaaaaa, L"")) ExitProcess(2);
    fill(&info);
    SetLastError(0x1234);
    if (SHGetFileInfoW(NULL, 0, &info, sizeof(info), 0) || GetLastError() != 0x1234 ||
        !unchanged(&info)) ExitProcess(3);
    if (SHGetFileInfoW(present, 0, NULL, sizeof(info), 0) || GetLastError() != 0x1234) ExitProcess(4);
    if (!SHGetFileInfoW(L"", 0, &info, sizeof(info), 0) || GetLastError() != ERROR_INVALID_PARAMETER ||
        !initialized(&info, 0xaaaaaaaa, L"")) ExitProcess(5);
    fill(&info);
    if (!SHGetFileInfoW(present, 0, &info, 0, 0) || !initialized(&info, 0xaaaaaaaa, L"")) ExitProcess(6);
    fill(&info);
    if (!SHGetFileInfoW(present, 0, &info, sizeof(info), SHGFI_DISPLAYNAME) ||
        !initialized(&info, 0, L"Windows")) ExitProcess(7);
    fill(&info);
    if (!SHGetFileInfoW(absent, FILE_ATTRIBUTE_NORMAL, &info, sizeof(info), SHGFI_DISPLAYNAME | SHGFI_USEFILEATTRIBUTES) ||
        !initialized(&info, 0, L"NT61-fileinfo-nonexistent.zzz")) ExitProcess(8);
    fill(&info);
    if (SHGetFileInfoW(present, 0, &info, sizeof(info), SHGFI_ICON) || GetLastError() != ERROR_CALL_NOT_IMPLEMENTED ||
        !unchanged(&info)) ExitProcess(9);
    ExitProcess(37);
}
