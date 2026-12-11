typedef __WCHAR_TYPE__ WCHAR;
typedef __INTPTR_TYPE__ LPARAM;
typedef __UINTPTR_TYPE__ WPARAM;
typedef unsigned int UINT;
typedef int BOOL;
typedef void *HWND;
typedef void *PIDLIST_ABSOLUTE;
typedef const void *PCIDLIST_ABSOLUTE;
#define CALLBACK __stdcall
#define IMPORT __declspec(dllimport)
#define TRUE 1
#define FALSE 0
#define MAX_PATH 260
#define BFFM_INITIALIZED 1
#define BFFM_SELCHANGED 2
#define BFFM_ENABLEOK 0x465
#define BFFM_SETSELECTIONW 0x467
#define WM_COMMAND 0x111
#define IDOK 1
#define IDCANCEL 2

typedef struct {
    HWND hwndOwner;
    PCIDLIST_ABSOLUTE pidlRoot;
    WCHAR *pszDisplayName;
    const WCHAR *lpszTitle;
    UINT ulFlags;
    int (CALLBACK *lpfn)(HWND, UINT, LPARAM, LPARAM);
    LPARAM lParam;
    int iImage;
} BROWSEINFOW;
_Static_assert(sizeof(BROWSEINFOW) == (sizeof(void *) == 4 ? 32 : 64), "BROWSEINFOW ABI");

IMPORT __declspec(noreturn) void CALLBACK ExitProcess(UINT);
IMPORT int CALLBACK CoInitializeEx(void *, UINT);
IMPORT void CALLBACK CoUninitialize(void);
IMPORT void CALLBACK CoTaskMemFree(void *);
IMPORT PIDLIST_ABSOLUTE CALLBACK SHBrowseForFolderW(BROWSEINFOW *);
IMPORT BOOL CALLBACK SHGetPathFromIDListW(PCIDLIST_ABSOLUTE, WCHAR *);
IMPORT BOOL CALLBACK IsWindow(HWND);
IMPORT BOOL CALLBACK PostMessageW(HWND, UINT, WPARAM, LPARAM);
IMPORT LPARAM CALLBACK SendMessageW(HWND, UINT, WPARAM, LPARAM);

#ifdef SHELL_BROWSE_EDIT_INPUT
IMPORT BOOL CALLBACK CreateDirectoryW(const WCHAR *, void *);
IMPORT UINT CALLBACK GetFileAttributesW(const WCHAR *);
IMPORT UINT CALLBACK GetLastError(void);
IMPORT BOOL CALLBACK SetFileSecurityW(const WCHAR *, UINT, const void *);
#if __SIZEOF_POINTER__ == 4
#define CREATE_PARENT L"C:\\tests\\Browse32"
#define READ_ONLY_PARENT L"C:\\tests\\BrowseReadOnly32"
#else
#define CREATE_PARENT L"C:\\tests\\Browse64"
#define READ_ONLY_PARENT L"C:\\tests\\BrowseReadOnly64"
#endif
static const WCHAR create_parent[] = CREATE_PARENT;
static const WCHAR created_path[] = CREATE_PARENT L"\\New folder";
static const WCHAR read_only_parent[] = READ_ONLY_PARENT;
static const WCHAR blocked_path[] = READ_ONLY_PARENT L"\\New folder";
static const unsigned int list_only_descriptor[] = {
    0x80040001, 0, 0, 0, 20,
    0x001c0002, 1,
    0x00140000, 1, 0x00000101, 0x01000000, 0,
};
static const WCHAR *creation_parent;
#endif

static const WCHAR initial_path[] = L"C:\\Windows";
#if defined(SHELL_BROWSE_POINTER_INPUT) || defined(SHELL_BROWSE_EDIT_INPUT)
static const WCHAR target[] = L"C:\\Windows\\Fonts";
static const WCHAR display_name[] = L"Fonts";
#else
static const WCHAR target[] = L"C:\\Windows";
static const WCHAR display_name[] = L"Windows";
#endif
static WCHAR display[MAX_PATH];
static WCHAR observed[MAX_PATH];
static BROWSEINFOW info;
static unsigned initialized;
static BOOL selected, posted, cancel;

static BOOL equal(const WCHAR *left, const WCHAR *right)
{
    while (*left && *left == *right) {
        ++left;
        ++right;
    }
    return *left == *right;
}

static int CALLBACK observe(HWND window, UINT message, LPARAM parameter, LPARAM cookie)
{
    if (cookie != (cancel ? 0x654321 : 0x123456)) ExitProcess(81);
    if (message == BFFM_INITIALIZED) {
        if (++initialized != 1 || !IsWindow(window)) ExitProcess(82);
        const WCHAR *path = initial_path;
#ifdef SHELL_BROWSE_EDIT_INPUT
        if (creation_parent) path = creation_parent;
#endif
        if (!PostMessageW(window, BFFM_SETSELECTIONW, TRUE, (LPARAM)path)) ExitProcess(83);
    } else if (message == BFFM_SELCHANGED) {
        if (!parameter) ExitProcess(84);
        if (!SHGetPathFromIDListW((PCIDLIST_ABSOLUTE)parameter, observed)) return 0;
#ifdef SHELL_BROWSE_EDIT_INPUT
        if (creation_parent) {
            const WCHAR *expected = creation_parent == create_parent ? created_path : read_only_parent;
            if (equal(observed, expected)) selected = TRUE;
            return 0;
        }
#endif
        if (equal(observed, target)) {
            selected = TRUE;
            SendMessageW(window, BFFM_ENABLEOK, 0, TRUE);
#if !defined(SHELL_BROWSE_POINTER_INPUT) && !defined(SHELL_BROWSE_EDIT_INPUT)
            if (!posted && initialized) {
                posted = PostMessageW(window, WM_COMMAND, cancel ? IDCANCEL : IDOK, 0);
                if (!posted) ExitProcess(85);
            }
#endif
        }
#ifndef SHELL_BROWSE_EDIT_INPUT
        else {
            SendMessageW(window, BFFM_ENABLEOK, 0, FALSE);
        }
#endif
    }
    return 0;
}

static void run(BOOL should_cancel)
{
    cancel = should_cancel;
    initialized = 0;
    selected = posted = FALSE;
    display[0] = L'x';
    info.pszDisplayName = display;
    info.lpszTitle = L"Select the test directory";
#ifdef SHELL_BROWSE_EDIT_INPUT
    info.ulFlags = should_cancel && !creation_parent ? 0x251 : 0x51;
#else
    info.ulFlags = 0x41;
#endif
    info.lpfn = observe;
    info.lParam = cancel ? 0x654321 : 0x123456;
    PIDLIST_ABSOLUTE result = SHBrowseForFolderW(&info);
    if (!initialized) ExitProcess(86);
#ifdef SHELL_BROWSE_EDIT_INPUT
    if ((!cancel || creation_parent) && !selected) ExitProcess(86);
#else
    if (!selected) ExitProcess(86);
#endif
#if !defined(SHELL_BROWSE_POINTER_INPUT) && !defined(SHELL_BROWSE_EDIT_INPUT)
    if (!posted) ExitProcess(86);
#endif
    if (cancel) {
        if (result || display[0]) ExitProcess(87);
    } else {
        if (!result || !SHGetPathFromIDListW(result, observed)) ExitProcess(88);
        if (!equal(observed, target) || !equal(display, display_name)) ExitProcess(89);
        CoTaskMemFree(result);
    }
}

void CALLBACK probe(void)
{
    if (CoInitializeEx(0, 2) < 0) ExitProcess(80);
    run(FALSE);
    run(TRUE);
#ifdef SHELL_BROWSE_EDIT_INPUT
    if (!CreateDirectoryW(create_parent, 0)) ExitProcess(90);
    if (GetFileAttributesW(created_path) != (UINT)-1) ExitProcess(91);
    creation_parent = create_parent;
    run(TRUE);
    UINT attributes = GetFileAttributesW(created_path);
    if (attributes == (UINT)-1 || !(attributes & 0x10)) ExitProcess(92);
    if (!CreateDirectoryW(read_only_parent, 0)) ExitProcess(93);
    if (!SetFileSecurityW(read_only_parent, 4, list_only_descriptor)) ExitProcess(94);
    if (CreateDirectoryW(READ_ONLY_PARENT L"\\direct", 0) || GetLastError() != 5) ExitProcess(95);
    creation_parent = read_only_parent;
    run(TRUE);
    if (GetFileAttributesW(blocked_path) != (UINT)-1) ExitProcess(96);
#endif
    CoUninitialize();
    ExitProcess(37);
}
