#include "lab_map/hijack.h"
#include <tlhelp32.h>
#include <cstdio>
#include <vector>
#include <string>

static bool process_alive(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) return false;
    DWORD code = 0;
    bool alive = (GetExitCodeProcess(h, &code) && code == STILL_ACTIVE);
    CloseHandle(h);
    return alive;
}

DWORD pick_worker_thread(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    DWORD first = 0, other = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            if (!first) first = te.th32ThreadID;
            if (te.th32ThreadID != pid && !other) other = te.th32ThreadID;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return other ? other : first;
}

int hijack_and_wait(DWORD pid, DWORD tid, void* stub, void* paramBlock,
                    ULONGLONG flagAddr, int maxAttempts, int& attemptsOut,
                    DWORD& flagOut, std::wstring& err) {
    attemptsOut = 0;
    flagOut = 0;

    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
    if (!th) {
        wchar_t buf[96];
        swprintf(buf, 96, L"OpenThread(%lu) falhou: %lu", tid, GetLastError());
        err = buf;
        return 13;
    }

    HANDLE hr = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hr) {
        wchar_t buf[96];
        swprintf(buf, 96, L"OpenProcess(read) falhou: %lu", GetLastError());
        err = buf;
        CloseHandle(th);
        return 14;
    }

    DWORD flag = 0;
    int attempts = 0;
    for (attempts = 1; attempts <= maxAttempts; ++attempts) {
        if (!process_alive(pid)) {
            err = L"processo alvo encerrou durante o sequestro";
            CloseHandle(hr);
            CloseHandle(th);
            attemptsOut = attempts;
            return 17;
        }
        SuspendThread(th);
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        bool hijacked = false;
        if (GetThreadContext(th, &ctx)) {
            ctx.Rip = (DWORD64)stub;
            ctx.Rcx = (ULONGLONG)paramBlock;
            ctx.Rdx = 1;
            ctx.R8 = 0;
            ctx.R9 = 0;
            hijacked = (SetThreadContext(th, &ctx) != 0);
        }
        ResumeThread(th);
        if (!hijacked) {
            Sleep(20);
            continue;
        }

        // Espera o DllMain/JNI terminar antes de re-sequestrar a thread.
        flag = 0;
        for (int i = 0; i < 50; ++i) { // ate ~500 ms por tentativa
            Sleep(10);
            flag = 0;
            if (ReadProcessMemory(hr, (LPCVOID)flagAddr, &flag, sizeof(flag), nullptr) && flag) break;
            if (!process_alive(pid)) {
                err = L"processo alvo encerrou durante o sequestro";
                CloseHandle(hr);
                CloseHandle(th);
                attemptsOut = attempts;
                return 17;
            }
        }
        if (flag) break;
    }
    CloseHandle(hr);
    CloseHandle(th);

    attemptsOut = attempts;
    flagOut = flag;
    if (!flag) {
        err = L"entrypoint nao executou (flag vazia)";
        return 16;
    }
    return 0;
}

int hijack_via_remote_thread(DWORD pid, void* stub, ULONGLONG flagAddr,
                             int& attemptsOut, DWORD& flagOut, DWORD& tidOut,
                             std::wstring& err) {
    attemptsOut = 0;
    flagOut = 0;
    tidOut = 0;

    // Sem PROCESS_VM_WRITE (0x20) nem PROCESS_VM_OPERATION (0x08) no handle.
    HANDLE h = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) {
        wchar_t buf[96];
        swprintf(buf, 96, L"OpenProcess(thread) falhou: %lu", GetLastError());
        err = buf;
        return 4;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC nominal = k32 ? GetProcAddress(k32, "LoadLibraryW") : nullptr;
    if (!nominal) {
        err = L"LoadLibraryW nao encontrada em kernel32.dll";
        CloseHandle(h);
        return 7;
    }

    DWORD tid = 0;
    HANDLE th = CreateRemoteThread(
        h, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<void (*)()>(nominal)),
        nullptr,
        CREATE_SUSPENDED,
        &tid);
    CloseHandle(h);
    if (!th) {
        wchar_t buf[96];
        swprintf(buf, 96, L"CreateRemoteThread falhou: %lu", GetLastError());
        err = buf;
        return 7;
    }
    tidOut = tid;

    HANDLE thc = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, tid);
    if (!thc) {
        wchar_t buf[96];
        swprintf(buf, 96, L"OpenThread(%lu) falhou: %lu", tid, GetLastError());
        err = buf;
        TerminateThread(th, 0);
        CloseHandle(th);
        return 13;
    }

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    bool ok = false;
    if (GetThreadContext(thc, &ctx)) {
        ctx.Rip = (DWORD64)stub;
        ok = (SetThreadContext(thc, &ctx) != 0);
    }
    if (!ok) {
        wchar_t buf[96];
        swprintf(buf, 96, L"contexto da thread falhou: %lu", GetLastError());
        err = buf;
        CloseHandle(thc);
        TerminateThread(th, 0);
        CloseHandle(th);
        return 13;
    }
    ResumeThread(thc);
    CloseHandle(thc);

    HANDLE hr = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hr) {
        wchar_t buf[96];
        swprintf(buf, 96, L"OpenProcess(read) falhou: %lu", GetLastError());
        err = buf;
        CloseHandle(th);
        return 8;
    }

    attemptsOut = 1;
    DWORD flag = 0;
    for (int i = 0; i < 500; ++i) { // ate ~5 s
        Sleep(10);
        flag = 0;
        if (ReadProcessMemory(hr, (LPCVOID)flagAddr, &flag, sizeof(flag), nullptr) && flag) break;
        if (!process_alive(pid)) {
            err = L"processo alvo encerrou durante o sequestro";
            CloseHandle(hr);
            CloseHandle(th);
            return 17;
        }
    }
    CloseHandle(hr);
    CloseHandle(th);
    flagOut = flag;
    if (!flag) {
        err = L"entrypoint nao executou (flag vazia)";
        return 16;
    }
    return 0;
}
