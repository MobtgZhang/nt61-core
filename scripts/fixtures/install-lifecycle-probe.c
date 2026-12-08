#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#ifdef NT61_STANDARD_LIFECYCLE
#define INSTALL_ROOT L"C:\\Users\\alice"
#else
#define INSTALL_ROOT L"C:"
#endif

#ifdef _WIN64
#define INSTALL_DIR INSTALL_ROOT L"\\nt61-install-probe64"
#else
#define INSTALL_DIR INSTALL_ROOT L"\\nt61-install-probe32"
#endif

static const wchar_t application[] = INSTALL_DIR L"\\app.exe";
static const wchar_t version_path[] = INSTALL_DIR L"\\version.dat";
static const wchar_t settings[] = INSTALL_DIR L"\\settings.dat";
static const wchar_t payload_name[] = L"\\app.exe";
static wchar_t module_path[MAX_PATH];
static unsigned char executable[65536];
static SECURITY_DESCRIPTOR_RELATIVE null_dacl = {1, 0, SE_SELF_RELATIVE | SE_DACL_PRESENT, 0, 0, 0, 0};
static unsigned char adjacent_before[1024];
static unsigned char descriptor[1024];

static BOOL write_bytes(const wchar_t *path, DWORD disposition, const void *bytes, DWORD count) {
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, disposition, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    DWORD written = 0;
    BOOL success = WriteFile(file, bytes, count, &written, NULL) && written == count && FlushFileBuffers(file);
    return CloseHandle(file) && success;
}

static int read_byte(const wchar_t *path) {
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return -1;
    unsigned char byte = 0;
    DWORD count = 0;
    BOOL success = ReadFile(file, &byte, 1, &count, NULL) && count == 1;
    return CloseHandle(file) && success ? byte : -1;
}

static void expect_byte(const wchar_t *path, int expected, DWORD stage) {
    int actual = read_byte(path);
    if (actual != expected) ExitProcess(stage | (actual < 0 ? 0x100 : (DWORD)actual));
}

static void copy_application(void) {
    HANDLE input = CreateFileW(module_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (input == INVALID_HANDLE_VALUE) ExitProcess(0xe1040000u | GetLastError());
    LARGE_INTEGER size;
    DWORD count = 0;
    if (!GetFileSizeEx(input, &size) || size.QuadPart <= 0 || size.QuadPart > sizeof(executable))
        ExitProcess(0xe1050000u | GetLastError());
    if (!ReadFile(input, executable, (DWORD)size.QuadPart, &count, NULL) || count != (DWORD)size.QuadPart)
        ExitProcess(0xe1060000u | GetLastError());
    if (!CloseHandle(input)) ExitProcess(0xe1070000u | GetLastError());
    if (!write_bytes(application, CREATE_NEW, executable, count)) ExitProcess(0xe1080000u | GetLastError());
}

static BOOL run_application(DWORD expected) {
    STARTUPINFOW startup = {.cb = sizeof(STARTUPINFOW)};
    PROCESS_INFORMATION process;
    if (!CreateProcessW(application, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process))
        return FALSE;
    DWORD code = 0;
    BOOL success = WaitForSingleObject(process.hProcess, 15000) == WAIT_OBJECT_0
        && GetExitCodeProcess(process.hProcess, &code) && code == expected;
    CloseHandle(process.hThread);
    return CloseHandle(process.hProcess) && success;
}

static BOOL has_null_dacl(void) {
    DWORD needed = 0;
    return GetFileSecurityW(version_path, DACL_SECURITY_INFORMATION,
            (PSECURITY_DESCRIPTOR)descriptor, sizeof(descriptor), &needed)
        && needed >= sizeof(null_dacl) && (descriptor[2] & SE_DACL_PRESENT)
        && descriptor[16] == 0 && descriptor[17] == 0 && descriptor[18] == 0 && descriptor[19] == 0;
}

static BOOL is_missing(const wchar_t *path, DWORD expected_error) {
    return GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES && GetLastError() == expected_error;
}

static DWORD check_deleted_application(void) {
    for (unsigned attempt = 0; attempt < 40; ++attempt) {
        if (GetFileAttributesW(application) != INVALID_FILE_ATTRIBUTES) return ERROR_ALREADY_EXISTS;
        DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND) return ERROR_SUCCESS;
        if (error != ERROR_ACCESS_DENIED) return error;
        Sleep(50);
    }
    return ERROR_ACCESS_DENIED;
}

#if NT61_STANDARD_LIFECYCLE == 2
void WINAPI probe(void) {
    expect_byte(settings, 'c', 0xa0000);
    expect_byte(version_path, '1', 0xb0000);
    if (!has_null_dacl()) ExitProcess(17);
    if (!run_application(53)) ExitProcess(18);
    if (!write_bytes(version_path, TRUNCATE_EXISTING, "2", 1) || !has_null_dacl()) ExitProcess(10);
    expect_byte(version_path, '2', 0x90000);
    if (!run_application(61)) ExitProcess(11);
    if (!DeleteFileW(application) || !DeleteFileW(version_path)) ExitProcess(14);
    DWORD application_error = check_deleted_application();
    if (application_error) ExitProcess(0x10000 | application_error);
    if (!is_missing(version_path, ERROR_FILE_NOT_FOUND)) ExitProcess(0x20000 | GetLastError());
    expect_byte(settings, 'c', 0xc0000);
    ExitProcess(37);
}
#else
void WINAPI probe(void) {
    DWORD length = GetModuleFileNameW(NULL, module_path, ARRAYSIZE(module_path));
    if (!length || length >= ARRAYSIZE(module_path)) ExitProcess(1);
    if (length >= ARRAYSIZE(payload_name) - 1) {
        const wchar_t *suffix = module_path + length - (ARRAYSIZE(payload_name) - 1);
        unsigned index = 0;
        while (suffix[index] == payload_name[index] && suffix[index]) ++index;
        if (index == ARRAYSIZE(payload_name) - 1) {
            expect_byte(settings, 'c', 0x30000);
            int version = read_byte(version_path);
            if (version == '1') ExitProcess(53);
            if (version == '2') ExitProcess(61);
            ExitProcess(0x40000 | (version < 0 ? 0x100 : (DWORD)version));
        }
    }

    if (!is_missing(INSTALL_DIR, ERROR_FILE_NOT_FOUND)) ExitProcess(0xd0000 | GetLastError());
    if (!CreateDirectoryW(INSTALL_DIR, NULL)) ExitProcess(0xe0000 | GetLastError());
    if (GetFileAttributesW(INSTALL_DIR) == INVALID_FILE_ATTRIBUTES)
        ExitProcess(0xe1090000u | GetLastError());
    copy_application();
    if (!write_bytes(version_path, CREATE_NEW, "1", 1)) ExitProcess(5);
    expect_byte(version_path, '1', 0x50000);
    if (!write_bytes(settings, CREATE_NEW, "c", 1)) ExitProcess(6);
    expect_byte(version_path, '1', 0x60000);
    expect_byte(settings, 'c', 0x70000);
    DWORD selection = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    DWORD adjacent_size = 0;
    if (!GetFileSecurityW(settings, selection, (PSECURITY_DESCRIPTOR)adjacent_before,
            sizeof(adjacent_before), &adjacent_size)) ExitProcess(7);
    if (!SetFileSecurityW(version_path, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)&null_dacl)
            || !has_null_dacl()) ExitProcess(8);
    expect_byte(version_path, '1', 0x80000);
    if (!run_application(53)) ExitProcess(9);

#if NT61_STANDARD_LIFECYCLE == 1
    DWORD adjacent_after_size = 0;
    if (!GetFileSecurityW(settings, selection, (PSECURITY_DESCRIPTOR)descriptor,
            sizeof(descriptor), &adjacent_after_size) || adjacent_size != adjacent_after_size) ExitProcess(12);
    for (DWORD index = 0; index < adjacent_size; ++index)
        if (adjacent_before[index] != descriptor[index]) ExitProcess(13);
#else
    if (!write_bytes(version_path, TRUNCATE_EXISTING, "2", 1) || !has_null_dacl()) ExitProcess(10);
    expect_byte(version_path, '2', 0x90000);
    if (!run_application(61)) ExitProcess(11);
    DWORD adjacent_after_size = 0;
    if (!GetFileSecurityW(settings, selection, (PSECURITY_DESCRIPTOR)descriptor,
            sizeof(descriptor), &adjacent_after_size) || adjacent_size != adjacent_after_size) ExitProcess(12);
    for (DWORD index = 0; index < adjacent_size; ++index)
        if (adjacent_before[index] != descriptor[index]) ExitProcess(13);

    if (!DeleteFileW(application) || !DeleteFileW(version_path)) ExitProcess(14);
    DWORD application_error = check_deleted_application();
    if (application_error) ExitProcess(0x10000 | application_error);
    if (!is_missing(version_path, ERROR_FILE_NOT_FOUND)) ExitProcess(0x20000 | GetLastError());
    if (read_byte(settings) != 'c') ExitProcess(15);
    if (!DeleteFileW(settings) || !RemoveDirectoryW(INSTALL_DIR) || !is_missing(INSTALL_DIR, ERROR_FILE_NOT_FOUND))
        ExitProcess(16);
#endif
    ExitProcess(37);
}
#endif
