typedef __WCHAR_TYPE__ WCHAR;
typedef unsigned int UINT;
typedef void *HWND;
#define WINAPI __stdcall
#define IMPORT __declspec(dllimport)

typedef struct {
    UINT size;
    HWND owner;
    void *instance;
    const void *text;
    const void *caption;
    UINT style;
    const void *icon;
    __UINTPTR_TYPE__ context;
    void *callback;
    UINT language;
} MessageBoxParameters;

_Static_assert(sizeof(MessageBoxParameters) == (sizeof(void *) == 4 ? 40 : 80), "MSGBOXPARAMSW ABI");

IMPORT __declspec(noreturn) void WINAPI ExitProcess(UINT);
IMPORT int WINAPI OpenClipboard(HWND);
IMPORT int WINAPI EmptyClipboard(void);
IMPORT int WINAPI CloseClipboard(void);
IMPORT int WINAPI IsClipboardFormatAvailable(UINT);
IMPORT int WINAPI MessageBoxA(HWND, const char *, const char *, UINT);
IMPORT int WINAPI MessageBoxW(HWND, const WCHAR *, const WCHAR *, UINT);
IMPORT int WINAPI MessageBoxIndirectA(const MessageBoxParameters *);
IMPORT int WINAPI MessageBoxIndirectW(const MessageBoxParameters *);
IMPORT int WINAPI MessageBoxExA(HWND, const char *, const char *, UINT, unsigned short);
IMPORT int WINAPI MessageBoxExW(HWND, const WCHAR *, const WCHAR *, UINT, unsigned short);

static const MessageBoxParameters information = {
    sizeof(MessageBoxParameters), 0, 0,
    "The total is \2005. Press Cancel to close this message.", "Information", 0x41,
    0, 0, 0, 0x0409,
};

static const MessageBoxParameters question = {
    sizeof(MessageBoxParameters), 0, 0,
    L"Do you want to keep these changes?\r\nYou can cancel to return to the previous step.",
    L"Confirm Changes", 0x123, 0, 0, 0, 0,
};

#define LONG_LINE L"The diagnostic stream includes several records, including code \u20ac42.\r\n"
#define LONG_SECTION LONG_LINE LONG_LINE LONG_LINE LONG_LINE LONG_LINE LONG_LINE LONG_LINE LONG_LINE
static const WCHAR long_message[] = L"Beginning of the diagnostic report.\r\n"
    LONG_SECTION LONG_SECTION LONG_SECTION LONG_SECTION
    LONG_SECTION LONG_SECTION LONG_SECTION LONG_SECTION
    L"End of the diagnostic report.";
_Static_assert(sizeof(long_message) / sizeof(WCHAR) > 4096, "message spans multiple packets");

void WINAPI probe(void)
{
    if (!OpenClipboard(0) || !EmptyClipboard() || !CloseClipboard()) ExitProcess(88);
    if (IsClipboardFormatAvailable(13)) ExitProcess(89);
    if (MessageBoxA(0, "The operation is complete.", "Message", 0) != 1) ExitProcess(81);
    if (!IsClipboardFormatAvailable(13)) ExitProcess(87);
    if (MessageBoxIndirectA(&information) != 2) ExitProcess(82);
    if (MessageBoxExW(0, L"Some files are still open.\r\nClose them before continuing.", L"Warning", 0x30, 0x0409) != 1) ExitProcess(83);
    if (MessageBoxW(0, L"The operation could not be completed.\r\nDo you want to try again?", L"Error", 0x114) != 7) ExitProcess(84);
    if (MessageBoxIndirectW(&question) != 2) ExitProcess(85);
    if (MessageBoxExA(0, "The operation is complete.", "Message", 0, 0x0409) != 1) ExitProcess(86);
    if (MessageBoxW(0, long_message, L"Diagnostic Report", 0x40) != 1) ExitProcess(90);
    ExitProcess(37);
}
