#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static const wchar_t class_name[] = L"Nt61WindowPaintProbe";
static const RECT first = {2, 3, 10, 15};
static const RECT second = {6, 1, 18, 8};
static const RECT clipped = {-5, -6, 4, 5};
static RECT painted;
static unsigned paint_count;
static BOOL erased;
static BOOL erase_background;

static BOOL matches(LONG left, LONG top, LONG right, LONG bottom) {
    return painted.left == left && painted.top == top && painted.right == right && painted.bottom == bottom;
}

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM word, LPARAM value) {
    if (message == WM_ERASEBKGND) return erase_background;
    if (message != WM_PAINT) return DefWindowProcW(window, message, word, value);
    PAINTSTRUCT paint;
    HDC dc = BeginPaint(window, &paint);
    if (!dc || dc != paint.hdc) ExitProcess(10);
    if (!GetDeviceCaps(dc, LOGPIXELSX)) ExitProcess(11);
    painted.left = paint.rcPaint.left;
    painted.top = paint.rcPaint.top;
    painted.right = paint.rcPaint.right;
    painted.bottom = paint.rcPaint.bottom;
    erased = paint.fErase;
    if (!EndPaint(window, &paint)) ExitProcess(12);
    ++paint_count;
    return 0;
}

void WINAPI probe(void) {
    WNDCLASSEXW wc;
    wc.cbSize = sizeof(wc);
    wc.style = 0;
    wc.lpfnWndProc = window_proc;
    wc.cbClsExtra = 0;
    wc.cbWndExtra = 0;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hIcon = NULL;
    wc.hCursor = NULL;
    wc.hbrBackground = NULL;
    wc.lpszMenuName = NULL;
    wc.lpszClassName = class_name;
    wc.hIconSm = NULL;
    if (!RegisterClassExW(&wc)) ExitProcess(1);
    HWND window = CreateWindowExW(0, class_name, class_name, WS_OVERLAPPEDWINDOW,
        32, 32, 240, 160, NULL, NULL, wc.hInstance, NULL);
    if (!window) ExitProcess(2);
    erase_background = TRUE;
    ShowWindow(window, SW_SHOW);
    if (!UpdateWindow(window)) ExitProcess(3);
    erase_background = FALSE;
    paint_count = 0;

    if (!InvalidateRect(window, &first, FALSE) || !InvalidateRect(window, &second, FALSE)) ExitProcess(4);
    if (!UpdateWindow(window)) ExitProcess(5);
    if (paint_count != 1) ExitProcess(0x10000 | paint_count);
    if (erased) ExitProcess(17);
    if (!matches(2, 1, 18, 15)) ExitProcess(0x20000000 | ((DWORD)(painted.left & 63) << 18)
        | ((DWORD)(painted.top & 63) << 12) | ((DWORD)(painted.right & 63) << 6) | (DWORD)(painted.bottom & 63));
    if (!UpdateWindow(window) || paint_count != 1) ExitProcess(6);

    if (!InvalidateRect(window, &clipped, TRUE) || !UpdateWindow(window)) ExitProcess(7);
    if (paint_count != 2 || !erased || !matches(0, 0, 4, 5)) ExitProcess(8);
    erase_background = TRUE;
    if (!InvalidateRect(window, &first, TRUE) || !UpdateWindow(window)) ExitProcess(13);
    if (paint_count != 3 || erased || !matches(2, 3, 10, 15)) ExitProcess(14);

    for (unsigned index = 0; index < 260; ++index) {
        if (!InvalidateRect(window, &first, FALSE) || !UpdateWindow(window) || paint_count != index + 4)
            ExitProcess(9);
    }
    if (!DestroyWindow(window)) ExitProcess(15);
    ExitProcess(37);
}
