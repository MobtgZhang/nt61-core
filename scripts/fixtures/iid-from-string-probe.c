#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>

static const wchar_t canonical[] = L"{00112233-4455-6677-8899-aAbBcCdDeEfF}";
static const unsigned char expected[] = {
    0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
};

static void check(const wchar_t *input, HRESULT expected_status, unsigned prefix, DWORD failure) {
    IID output;
    unsigned char *bytes = (unsigned char *)&output;
    for (unsigned index = 0; index < sizeof(output); ++index) bytes[index] = 0x5a;
    SetLastError(0x12345678);
    if (IIDFromString(input, &output) != expected_status || GetLastError() != 0x12345678)
        ExitProcess(failure);
    for (unsigned index = 0; index < sizeof(output); ++index) {
        unsigned char value = index < prefix ? (input ? expected[index] : 0) : 0x5a;
        if (bytes[index] != value) ExitProcess(failure + 1);
    }
}

void WINAPI probe(void) {
    check(canonical, S_OK, 16, 1);
    check(NULL, S_OK, 16, 3);
    check(L"00112233-4455-6677-8899-aAbBcCdDeEfF", E_INVALIDARG, 0, 5);
    check(L"{00112233-4455-6677-8899-aAbBcCdDeEfF} ", E_INVALIDARG, 0, 7);
    check(L"[00112233-4455-6677-8899-aAbBcCdDeEfF}", CO_E_IIDSTRING, 0, 9);
    check(L"{00112233-4455-6677-8899-aAbBcCdDeEfF]", CO_E_IIDSTRING, 16, 11);
    check(L"{00112233-4455-6677-8899-aAbBcCdDeEgF}", CO_E_IIDSTRING, 15, 13);
    check(L"{00112233-4455+6677-8899-aAbBcCdDeEfF}", CO_E_IIDSTRING, 4, 15);
    if (IIDFromString(canonical, NULL) != E_INVALIDARG) ExitProcess(17);
    ExitProcess(37);
}
