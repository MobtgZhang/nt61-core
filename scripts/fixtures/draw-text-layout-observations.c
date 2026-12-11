#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static BOOL report_case(HDC dc, const wchar_t *text, RECT rect, UINT format) {
    struct {
        int draw_text;
        int draw_text_ex;
        RECT draw_text_rect;
        RECT draw_text_ex_rect;
    } values;
    DWORD written;
    values.draw_text_rect = values.draw_text_ex_rect = rect;
    values.draw_text = DrawTextW(dc, text, -1, &values.draw_text_rect, format);
    values.draw_text_ex = DrawTextExW(dc, (wchar_t *)text, -1, &values.draw_text_ex_rect, format, NULL);
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &values, sizeof(values), &written, NULL)
        && written == sizeof(values);
}

void WINAPI probe(void) {
    static const struct {
        const wchar_t *text;
        LONG width;
        UINT format;
    } cases[] = {
        {L"AB\r\nAB", 300, DT_WORDBREAK},
        {L"AB\r\nAB", 300, 0},
        {L"AB AB", 35, DT_WORDBREAK},
        {L"AB AB", 18, DT_WORDBREAK},
        {L"AB AB", 10, DT_WORDBREAK},
        {L"AB   AB", 35, DT_WORDBREAK},
        {L"AB   AB", 45, DT_WORDBREAK},
        {L"AB   AB", 46, DT_WORDBREAK},
        {L"AB   AB", 20, DT_WORDBREAK},
        {L"AB   ", 35, DT_WORDBREAK},
        {L"AB   ", 35, 0},
        {L"AB   \r\nAB", 35, DT_WORDBREAK},
        {L"AB   \r\nAB", 35, 0},
        {L"AB\r\n", 35, DT_WORDBREAK},
        {L"AB\r\n\r\n", 35, DT_WORDBREAK},
        {L"   AB", 18, DT_WORDBREAK},
        {L"   ", 18, DT_WORDBREAK},
    };
    HDC dc = CreateCompatibleDC(NULL);
    if (!dc) ExitProcess(1);
    for (unsigned index = 0; index < ARRAYSIZE(cases); ++index) {
        RECT rect = {0, 0, cases[index].width, 200};
        if (!report_case(dc, cases[index].text, rect, cases[index].format | DT_CALCRECT))
            ExitProcess(2);
    }
    ExitProcess(37);
}
