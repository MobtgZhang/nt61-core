#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>

void WINAPI probe(void) {
    ULONG_PTR token;
    if (CoGetContextToken(&token) != CO_E_NOTINITIALIZED) ExitProcess(1);
    if (OleInitialize(NULL) != S_OK) ExitProcess(2);
    if (OleInitialize(NULL) != S_FALSE) ExitProcess(3);
    if (CoInitializeEx(NULL, COINIT_MULTITHREADED) != RPC_E_CHANGED_MODE) ExitProcess(4);
    OleUninitialize();
    if (CoGetContextToken(&token) != S_OK || !token) ExitProcess(5);
    OleUninitialize();
    if (CoGetContextToken(&token) != CO_E_NOTINITIALIZED) ExitProcess(6);

    if (CoInitializeEx(NULL, COINIT_MULTITHREADED) != S_OK) ExitProcess(7);
    if (OleInitialize(NULL) != RPC_E_CHANGED_MODE) ExitProcess(8);
    CoUninitialize();
    if (CoGetContextToken(&token) != CO_E_NOTINITIALIZED) ExitProcess(9);

    if (CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) != S_OK) ExitProcess(10);
    if (OleInitialize(NULL) != S_OK) ExitProcess(11);
    OleUninitialize();
    if (CoGetContextToken(&token) != S_OK || !token) ExitProcess(12);
    CoUninitialize();
    if (CoGetContextToken(&token) != CO_E_NOTINITIALIZED) ExitProcess(13);
    ExitProcess(37);
}
