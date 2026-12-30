#include "injector/classic.h"
#include "injector/remote_process.h"
#include <cstdio>
#include <cstdlib>

int inject_classic(DWORD pid, const wchar_t* dllPath, DWORD holdMs) {
    DWORD err = 0;
    HANDLE h = open_target_process(pid, err);
    if (!h) {
        fwprintf(stderr, L"OpenProcess(%lu) falhou: %lu\n", pid, err);
        return 2;
    }

    const size_t bytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    int stage = 0;
    LPVOID remote = copy_to_target(h, dllPath, bytes, PAGE_READWRITE, stage, err);
    if (!remote) {
        if (stage == 1) fwprintf(stderr, L"VirtualAllocEx falhou: %lu\n", err);
        else fwprintf(stderr, L"WriteProcessMemory falhou: %lu\n", err);
        CloseHandle(h);
        return stage == 1 ? 3 : 4;
    }

    LPTHREAD_START_ROUTINE loadLib = kernel32_thread_start("LoadLibraryW");
    if (!loadLib) {
        fwprintf(stderr, L"GetProcAddress(LoadLibraryW) falhou\n");
        VirtualFreeEx(h, remote, 0, MEM_RELEASE);
        CloseHandle(h);
        return 5;
    }

    HANDLE th = CreateRemoteThread(h, nullptr, 0, loadLib, remote, 0, nullptr);
    if (!th) {
        fwprintf(stderr, L"CreateRemoteThread falhou: %lu\n", GetLastError());
        VirtualFreeEx(h, remote, 0, MEM_RELEASE);
        CloseHandle(h);
        return 6;
    }
    WaitForSingleObject(th, 5000);
    DWORD code = 0;
    GetExitCodeThread(th, &code);
    wprintf(L"LoadLibraryW remoto: base da DLL = 0x%08lX (exit code %lu)\n", (unsigned long)code, code);
    CloseHandle(th);

    if (holdMs) {
        wprintf(L"segurando handles por %lu ms...\n", holdMs);
        Sleep(holdMs);
    }
    VirtualFreeEx(h, remote, 0, MEM_RELEASE);
    CloseHandle(h);
    return 0;
}
