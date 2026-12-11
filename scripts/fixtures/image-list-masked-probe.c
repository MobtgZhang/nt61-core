#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>

static const unsigned char bitmap[] = {
    'B', 'M', 70, 0, 0, 0, 0, 0, 0, 0, 62, 0, 0, 0,
    40, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, 1, 0, 4, 0,
    0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 0, 0, 0, 0, 0, 0, 0,
    255, 0, 255, 0, 0, 0, 255, 0,
    0x10, 0x01, 0, 0, 0x01, 0x10, 0, 0
};

static wchar_t path[MAX_PATH];
static const wchar_t suffix[] = L".fixture.bmp";

void WINAPI probe(void) {
    DWORD end = GetModuleFileNameW(NULL, path, MAX_PATH);
    if (!end || end + ARRAYSIZE(suffix) > MAX_PATH) ExitProcess(1);
    for (unsigned index = 0; index < ARRAYSIZE(suffix); ++index) path[end + index] = suffix[index];
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) ExitProcess(2);
    DWORD written = 0;
    if (!WriteFile(file, bitmap, sizeof(bitmap), &written, NULL) || written != sizeof(bitmap)) ExitProcess(3);
    if (!CloseHandle(file)) ExitProcess(4);

    HBITMAP source = LoadImageW(NULL, path, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
    if (!source) ExitProcess(5);
    if (!DeleteFileW(path)) ExitProcess(6);
    HIMAGELIST list = ImageList_Create(2, 2, ILC_COLOR4 | ILC_MASK, 0, 4);
    if (!list) ExitProcess(7);
    if (ImageList_AddMasked(list, NULL, CLR_DEFAULT) != -1 || ImageList_GetImageCount(list) != 0) ExitProcess(8);
    if (ImageList_AddMasked(list, source, CLR_DEFAULT) != 0 || ImageList_GetImageCount(list) != 2) ExitProcess(9);
    if (ImageList_AddMasked(list, source, RGB(255, 0, 255)) != 2 || ImageList_GetImageCount(list) != 4) ExitProcess(10);
    if (!DeleteObject(source) || ImageList_GetImageCount(list) != 4) ExitProcess(11);
    if (!ImageList_Remove(list, 1) || ImageList_GetImageCount(list) != 3) ExitProcess(12);
    if (!ImageList_Destroy(list)) ExitProcess(13);
    ExitProcess(37);
}
