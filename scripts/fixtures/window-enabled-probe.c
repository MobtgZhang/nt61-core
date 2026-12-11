#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static const wchar_t class_name[] = L"Nt61WindowEnabledProbe";

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM word, LPARAM value) {
    return DefWindowProcW(window, message, word, value);
}

void WINAPI probe(void) {
    WNDCLASSEXW window_class = {
        .cbSize = sizeof(WNDCLASSEXW),
        .lpfnWndProc = window_proc,
        .hInstance = GetModuleHandleW(NULL),
        .lpszClassName = class_name,
    };
    if (!RegisterClassExW(&window_class)) ExitProcess(1);
    HWND window = CreateWindowExW(0, class_name, class_name, WS_OVERLAPPEDWINDOW,
        32, 32, 240, 160, NULL, NULL, window_class.hInstance, NULL);
    if (!window || !IsWindowEnabled(window)) ExitProcess(2);
    HWND button = CreateWindowExW(0, L"BUTTON", L"OK", WS_CHILD | WS_VISIBLE | WS_DISABLED,
        10, 10, 70, 25, window, NULL, window_class.hInstance, NULL);
    if (!button || IsWindowEnabled(button)) ExitProcess(3);
    if (!EnableWindow(button, TRUE) || !IsWindowEnabled(button)) ExitProcess(4);
    if (EnableWindow(window, FALSE) || IsWindowEnabled(window)) ExitProcess(5);
    if (!IsWindowEnabled(button)) ExitProcess(6);
    if (!EnableWindow(window, TRUE) || !IsWindowEnabled(window)) ExitProcess(7);
    if (EnableWindow(button, FALSE) || IsWindowEnabled(button)) ExitProcess(8);
    if (IsWindowEnabled(NULL) || !DestroyWindow(button) || IsWindowEnabled(button)) ExitProcess(9);
    if (!DestroyWindow(window) || IsWindowEnabled(window)) ExitProcess(10);
    ExitProcess(37);
}
