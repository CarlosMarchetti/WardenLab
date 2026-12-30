#include "guard/watcher.h"
#include "guard/report.h"
#include "guard/strings.h"
#include "guard/wait.h"
#include <cstdio>
#include <string>
#include <vector>

namespace {

typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *fnNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
} SYSTEM_HANDLE_INFORMATION_EX;

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

fnNtQuerySystemInformation resolve_nqsi() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return nullptr;
    FARPROC raw = GetProcAddress(ntdll, "NtQuerySystemInformation");
    return reinterpret_cast<fnNtQuerySystemInformation>(reinterpret_cast<void (*)()>(raw));
}

std::wstring proc_name_by_pid(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"?";
    wchar_t buf[MAX_PATH]{};
    DWORD n = MAX_PATH;
    std::wstring out = L"?";
    if (QueryFullProcessImageNameW(h, 0, buf, &n)) out = buf;
    CloseHandle(h);
    return out;
}

// Ruido de sistema ou de outra sessao nao conta como "outro programa".
bool is_system_noise(DWORD pid, DWORD selfSession) {
    DWORD sess = 0;
    if (!ProcessIdToSessionId(pid, &sess) || sess != selfSession) return true;
    std::wstring full = proc_name_by_pid(pid);
    if (full == L"?") return false;
    size_t pos = full.find_last_of(L"\\/");
    std::wstring base = lower_wide(pos == std::wstring::npos ? full : full.substr(pos + 1));
    static const wchar_t* noise[] = {
        L"csrss.exe", L"conhost.exe", L"wininit.exe", L"services.exe",
        L"lsass.exe", L"smss.exe", L"winlogon.exe", L"dwm.exe",
        L"fontdrvhost.exe", L"registry", L"memcompression"
    };
    for (auto n : noise) {
        if (base == n) return true;
    }
    return false;
}

bool is_excluded_handle_process(const GuardOptions& opt, DWORD srcPid) {
    if (opt.handleExclude.empty()) return false;
    std::wstring full = proc_name_by_pid(srcPid);
    if (full == L"") return false;
    size_t pos = full.find_last_of(L"\\/");
    std::wstring base = lower_wide(pos == std::wstring::npos ? full : full.substr(pos + 1));
    for (const auto& excl : opt.handleExclude) {
        if (base == excl) return true;
    }
    return false;
}

void handle_pass(const GuardOptions& opt, fnNtQuerySystemInformation nqsi) {
    DWORD target = opt.targetPid;
    DWORD selfPid = GetCurrentProcessId();
    DWORD selfSession = 0;
    ProcessIdToSessionId(selfPid, &selfSession);

    HANDLE probe = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, target);
    if (!probe) {
        if (reporter().seen_once(L"hdl|probe|" + std::to_wstring(target))) {
            reporter().event(L"handle", L"PROCESSO_INACESSIVEL",
                             L"nao deu para abrir o processo alvo para conferir handles (pid " +
                             std::to_wstring(target) + L")", target);
        }
        return;
    }

    ULONG size = 1 << 20;
    std::vector<BYTE> buf;
    NTSTATUS st = 0;
    for (int tries = 0; tries < 8; ++tries) {
        buf.resize(size);
        ULONG ret = 0;
        st = nqsi(64 /*SystemExtendedHandleInformation*/, buf.data(), size, &ret);
        if (st == STATUS_INFO_LENGTH_MISMATCH) {
            size = ret + 0x10000;
            continue;
        }
        break;
    }
    if (st != 0) {
        CloseHandle(probe);
        return;
    }

    auto* shi = reinterpret_cast<SYSTEM_HANDLE_INFORMATION_EX*>(buf.data());

    // O campo Object e o ponteiro do objeto no kernel, igual para todos os handles.
    PVOID targetObj = nullptr;
    USHORT procTypeIdx = 0;
    for (ULONG_PTR i = 0; i < shi->NumberOfHandles; ++i) {
        const auto& e = shi->Handles[i];
        if ((DWORD)e.UniqueProcessId == selfPid && (HANDLE)e.HandleValue == probe) {
            targetObj = e.Object;
            procTypeIdx = e.ObjectTypeIndex;
            break;
        }
    }
    CloseHandle(probe);
    if (!targetObj) return;

    for (ULONG_PTR i = 0; i < shi->NumberOfHandles; ++i) {
        const auto& e = shi->Handles[i];
        if (e.Object != targetObj) continue;
        if (e.ObjectTypeIndex != procTypeIdx) continue;
        DWORD srcPid = (DWORD)e.UniqueProcessId;
        if (srcPid == target || srcPid == 0 || srcPid == 4 || srcPid == selfPid) continue;
        if (is_system_noise(srcPid, selfSession)) continue;
        if (is_excluded_handle_process(opt, srcPid)) continue;
        // PROCESS_VM_WRITE | PROCESS_VM_OPERATION
        if ((e.GrantedAccess & (0x0020u | 0x0008u)) == 0) continue;

        HANDLE src = OpenProcess(PROCESS_DUP_HANDLE, FALSE, srcPid);
        if (!src) {
            if (reporter().seen_once(L"hdl|unreadable|" + std::to_wstring(srcPid))) {
                wchar_t acc[16];
                swprintf(acc, 16, L"%X", e.GrantedAccess);
                reporter().event(L"handle", L"PROGRAMA_NAO_LEGIVEL_ACESSO_ESCRITA",
                                 L"programa que o launcher nao consegue ler com acesso de escrita ao jogo (pid " +
                                 std::to_wstring(srcPid) + L") GrantedAccess=0x" + acc, srcPid);
            }
            continue;
        }
        HANDLE dup = nullptr;
        if (DuplicateHandle(src, (HANDLE)e.HandleValue, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            if (GetProcessId(dup) == target) {
                if (reporter().seen_once(L"hdl|write|" + std::to_wstring(srcPid))) {
                    wchar_t acc[16];
                    swprintf(acc, 16, L"%X", e.GrantedAccess);
                    reporter().event(L"handle", L"PROGRAMA_COM_ACESSO_DE_ESCRITA",
                                     L"programa com acesso de escrita ao jogo (pid " + std::to_wstring(srcPid) +
                                     L", " + proc_name_by_pid(srcPid) + L") GrantedAccess=0x" + acc, srcPid);
                }
            }
            CloseHandle(dup);
        }
        CloseHandle(src);
    }
}

} // namespace

void run_handle_watcher(const GuardOptions& opt, StopFlag& stop) {
    auto nqsi = resolve_nqsi();
    if (!nqsi) {
        reporter().event(L"handle", L"SEM_API", L"NtQuerySystemInformation nao encontrada");
        return;
    }
    while (!stop.requested()) {
        handle_pass(opt, nqsi);
        if (opt.once) break;
        DWORD interval = opt.intervalMs < 500 ? 500 : opt.intervalMs;
        if (!sleep_interruptible(stop, interval)) break;
    }
}
