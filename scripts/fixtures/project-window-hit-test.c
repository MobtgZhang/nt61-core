#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <commctrl.h>

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM parameter, LPARAM data)
{
    return message == WM_NCCREATE;
}

void WINAPI window_probe(void)
{
    WNDCLASSEXW window_class = { .cbSize = sizeof(window_class), .lpfnWndProc = window_proc,
                                .lpszClassName = L"NT61WindowProbe" };
    if (!RegisterClassExW(&window_class))
        ExitProcess(10);
    HWND root = CreateWindowExW(0, window_class.lpszClassName, L"Window probe",
                               WS_VISIBLE | WS_OVERLAPPEDWINDOW, 80, 60, 420, 260,
                               NULL, NULL, NULL, NULL);
    if (!root)
        ExitProcess(11);
    HWND child = CreateWindowExW(0, L"EDIT", NULL, WS_CHILD | WS_VISIBLE,
                                70, 20, 60, 50, root, (HMENU)1, NULL, NULL);
    if (!child)
        ExitProcess(12);
    if (ChildWindowFromPoint(root, (POINT){80, 30}) != child)
        ExitProcess(13);
    if (ChildWindowFromPoint(root, (POINT){30, 80}) != root)
        ExitProcess(14);
    if (ChildWindowFromPoint(root, (POINT){-1, 30}) != NULL)
        ExitProcess(15);
    HMENU system_menu = GetSystemMenu(root, FALSE);
    if (!system_menu || GetSystemMenu(root, FALSE) != system_menu || GetSystemMenu(child, FALSE))
        ExitProcess(17);
    if (GetMenuState(system_menu, SC_CLOSE, MF_BYCOMMAND) != MF_ENABLED ||
        EnableMenuItem(system_menu, SC_CLOSE, MF_BYCOMMAND | MF_GRAYED) != MF_ENABLED ||
        GetMenuState(system_menu, SC_CLOSE, MF_BYCOMMAND) != MF_GRAYED)
        ExitProcess(18);
    if (CheckMenuItem(system_menu, SC_CLOSE, MF_BYCOMMAND | MF_CHECKED) != MF_UNCHECKED ||
        GetMenuState(system_menu, SC_CLOSE, MF_BYCOMMAND) != (MF_GRAYED | MF_CHECKED))
        ExitProcess(19);
    if (GetSystemMenu(root, TRUE) || GetMenuState(system_menu, SC_CLOSE, MF_BYCOMMAND) != (UINT)-1)
        ExitProcess(20);
    system_menu = GetSystemMenu(root, FALSE);
    if (!system_menu || GetMenuState(system_menu, SC_CLOSE, MF_BYCOMMAND) != MF_ENABLED)
        ExitProcess(21);
    if (SendMessageW(child, EM_GETLIMITTEXT, 0, 0) != 32767)
        ExitProcess(23);
    SendMessageA(child, EM_LIMITTEXT, 2, 0);
    if (SendMessageW(child, EM_GETLIMITTEXT, 0, 0) != 2)
        ExitProcess(24);
    if (!SendMessageW(child, WM_SETTEXT, 0, (LPARAM)L"abcd") ||
        SendMessageW(child, WM_GETTEXTLENGTH, 0, 0) != 4)
        ExitProcess(25);
    SendMessageW(child, EM_SETLIMITTEXT, 0, 0);
    if (SendMessageA(child, EM_GETLIMITTEXT, 0, 0) != 0x7ffffffe)
        ExitProcess(26);
    HWND status = CreateStatusWindowW(WS_VISIBLE, L"ready", root, 2);
    if (!status)
        ExitProcess(27);
    int edges[] = {210, -1};
    if (!SendMessageW(status, SB_SETPARTS, 2, (LPARAM)edges) ||
        SendMessageW(status, SB_SETPARTS, 0, (LPARAM)edges) ||
        SendMessageW(status, SB_GETPARTS, 0, 0) != 2)
        ExitProcess(28);
    int returned[] = {0, 0};
    if (SendMessageW(status, SB_GETPARTS, 2, (LPARAM)returned) != 2 ||
        returned[0] != 210 || returned[1] != -1)
        ExitProcess(29);
    if (!SendMessageA(status, SB_SETTEXTA, 1 | SBT_NOBORDERS, (LPARAM)"abc") ||
        SendMessageW(status, SB_GETTEXTLENGTHW, 1, 0) != MAKELONG(3, SBT_NOBORDERS) ||
        SendMessageW(status, SB_GETTEXTLENGTHW, 0, 0) != 5)
        ExitProcess(30);
    if (!DestroyWindow(root))
        ExitProcess(16);
    if (GetMenuState(system_menu, SC_CLOSE, MF_BYCOMMAND) != (UINT)-1)
        ExitProcess(22);
    ExitProcess(0);
}
