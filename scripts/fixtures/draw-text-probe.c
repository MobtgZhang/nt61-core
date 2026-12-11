#define WIN32_LEAN_AND_MEAN
#include <windows.h>

void WINAPI probe(void) {
    HDC dc = CreateCompatibleDC(NULL);
    if (!dc) ExitProcess(1);

    SIZE extent;
    TEXTMETRICW metrics;
    if (!GetTextExtentPoint32W(dc, L"AB", 2, &extent) || !GetTextMetricsW(dc, &metrics))
        ExitProcess(2);

    RECT measured = {3, 7, 303, 207};
    if (DrawTextW(dc, L"ABignored", 2, &measured, DT_CALCRECT | DT_NOPREFIX) != metrics.tmHeight)
        ExitProcess(3);
    if (measured.left != 3 || measured.top != 7 || measured.right != 3 + extent.cx
            || measured.bottom != 7 + metrics.tmHeight)
        ExitProcess(4);

    RECT multiline = {0, 0, 300, 200};
    if (DrawTextW(dc, L"AB\r\nAB", -1, &multiline, DT_CALCRECT | DT_WORDBREAK) != 2 * metrics.tmHeight
            || multiline.right != extent.cx || multiline.bottom != 2 * metrics.tmHeight)
        ExitProcess(5);

    RECT rendered = {0, 0, 200, 100};
    if (DrawTextW(dc, L"AB", -1, &rendered, DT_SINGLELINE | DT_VCENTER) != (100 + metrics.tmHeight) / 2
            || rendered.left != 0 || rendered.top != 0 || rendered.right != 200 || rendered.bottom != 100)
        ExitProcess(6);
    if (DrawTextW(NULL, L"AB", 2, &measured, DT_CALCRECT) != 0)
        ExitProcess(7);
    if (!DeleteDC(dc)) ExitProcess(8);
    ExitProcess(37);
}
