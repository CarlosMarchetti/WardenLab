#include "injector/remote_process.h"

HANDLE open_target_process(DWORD pid, DWORD& lastError) {
    HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!h) lastError = GetLastError();
    return h;
}

LPVOID copy_to_target(HANDLE h, const void* data, SIZE_T bytes, DWORD protect,
                      int& stage, DWORD& lastError) {
    stage = 0;
    LPVOID remote = VirtualAllocEx(h, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, protect);
    if (!remote) {
        stage = 1;
        lastError = GetLastError();
        return nullptr;
    }
    if (!WriteProcessMemory(h, remote, data, bytes, nullptr)) {
        stage = 2;
        lastError = GetLastError();
        VirtualFreeEx(h, remote, 0, MEM_RELEASE);
        return nullptr;
    }
    return remote;
}

LPTHREAD_START_ROUTINE kernel32_thread_start(const char* exportName) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return nullptr;
    FARPROC raw = GetProcAddress(k32, exportName);
    return reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<void (*)()>(raw));
}
