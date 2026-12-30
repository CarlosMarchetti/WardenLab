#include "guard/target.h"
#include "guard/strings.h"
#include <tlhelp32.h>

std::vector<ModRecord> enum_modules_toolhelp(DWORD pid) {
    std::vector<ModRecord> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            ModRecord r;
            r.name = me.szModule;
            r.path = me.szExePath;
            r.base = me.modBaseAddr;
            r.size = me.modBaseSize;
            out.push_back(r);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

DWORD find_pid_by_exe(const std::wstring& exe) {
    std::wstring want = lower_wide(exe);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (lower_wide(pe.szExeFile) == want) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}
