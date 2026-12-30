#include "injector/shellcode.h"
#include "injector/remote_process.h"
#include <cstdio>

int inject_shellcode(DWORD pid, DWORD holdMs) {
    DWORD err = 0;
    HANDLE h = open_target_process(pid, err);
    if (!h) {
        fwprintf(stderr, L"OpenProcess(%lu) falhou: %lu\n", pid, err);
        return 2;
    }

    const unsigned char sc[] = { 0xEB, 0xFE };
    int stage = 0;
    LPVOID remote = copy_to_target(h, sc, sizeof(sc), PAGE_EXECUTE_READWRITE, stage, err);
    if (!remote) {
        if (stage == 1) fwprintf(stderr, L"VirtualAllocEx falhou: %lu\n", err);
        else fwprintf(stderr, L"WriteProcessMemory falhou: %lu\n", err);
        CloseHandle(h);
        return stage == 1 ? 3 : 4;
    }

    HANDLE th = CreateRemoteThread(h, nullptr, 0, (LPTHREAD_START_ROUTINE)remote, nullptr, 0, nullptr);
    if (!th) {
        fwprintf(stderr, L"CreateRemoteThread falhou: %lu\n", GetLastError());
        CloseHandle(h);
        return 5;
    }
    wprintf(L"thread remota criada, start=0x%p (memoria privada RWX)\n", remote);
    if (holdMs) Sleep(holdMs);
    CloseHandle(th);
    CloseHandle(h);
    return 0;
}
