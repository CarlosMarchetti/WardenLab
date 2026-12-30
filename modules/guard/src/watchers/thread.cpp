#include "guard/watcher.h"
#include "guard/report.h"
#include "guard/strings.h"
#include "guard/target.h"
#include "guard/wait.h"
#include <tlhelp32.h>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *fnNtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);

fnNtQueryInformationThread resolve_nqit() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return nullptr;
    FARPROC raw = GetProcAddress(ntdll, "NtQueryInformationThread");
    return reinterpret_cast<fnNtQueryInformationThread>(reinterpret_cast<void (*)()>(raw));
}

void thread_pass(const GuardOptions& opt, fnNtQueryInformationThread nqit) {
    DWORD pid = opt.targetPid;
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return;

    auto mods = enum_modules_toolhelp(pid);
    std::vector<std::pair<UINT_PTR, UINT_PTR>> ranges;
    for (const auto& m : mods) ranges.push_back({ (UINT_PTR)m.base, (UINT_PTR)m.base + m.size });

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return;
    }
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            HANDLE th = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (!th) continue;
            UINT_PTR start = 0;
            ULONG retLen = 0;
            NTSTATUS st = nqit(th, 9 /*ThreadQuerySetWin32StartAddress*/, &start, sizeof(start), &retLen);
            CloseHandle(th);
            if (st != 0 || start == 0) continue;

            bool inModule = false;
            for (const auto& r : ranges) {
                if (start >= r.first && start < r.second) {
                    inModule = true;
                    break;
                }
            }
            if (inModule) continue;

            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQueryEx(h, (LPCVOID)start, &mbi, sizeof(mbi))) continue;

            if (mbi.Type == MEM_IMAGE) {
                if (reporter().seen_once(L"thr|img|" + std::to_wstring(start))) {
                    reporter().event(L"thread", L"THREAD_INJETADA_DLL_ESCONDIDA",
                                     L"thread " + std::to_wstring(te.th32ThreadID) +
                                     L" nasce numa DLL escondida em " + hex_ptr(start), pid);
                }
            } else {
                if (reporter().seen_once(L"thr|man|" + std::to_wstring(start))) {
                    reporter().event(L"thread", L"THREAD_INJETADA_CODIGO_A_MAO",
                                     L"thread " + std::to_wstring(te.th32ThreadID) +
                                     L" nasce em codigo fora de modulos (posto a mao) em " + hex_ptr(start), pid);
                }
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    CloseHandle(h);
}

} // namespace

void run_thread_watcher(const GuardOptions& opt, StopFlag& stop) {
    auto nqit = resolve_nqit();
    if (!nqit) {
        reporter().event(L"thread", L"SEM_API", L"NtQueryInformationThread nao encontrada");
        return;
    }
    while (!stop.requested()) {
        thread_pass(opt, nqit);
        if (opt.once) break;
        if (!sleep_interruptible(stop, opt.intervalMs)) break;
    }
}
