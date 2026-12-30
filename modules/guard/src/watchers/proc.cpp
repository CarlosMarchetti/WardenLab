#include "guard/watcher.h"
#include "guard/blacklist.h"
#include "guard/report.h"
#include "guard/strings.h"
#include "guard/wait.h"
#include <tlhelp32.h>

namespace {

void check_processes() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            std::wstring name = lower_wide(pe.szExeFile);
            for (const auto& bad : bl_processes()) {
                if (name == bad) {
                    std::wstring key = L"proc|" + name + L"|" + std::to_wstring(pe.th32ProcessID);
                    if (reporter().seen_once(key)) {
                        reporter().event(L"proc", L"PROGRAMA_PROIBIDO",
                                         L"processo proibido em execucao: " + name, pe.th32ProcessID);
                    }
                    break;
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

BOOL CALLBACK enum_window_cb(HWND hwnd, LPARAM) {
    wchar_t buf[512];
    int n = GetWindowTextW(hwnd, buf, 512);
    if (n <= 0) return TRUE;
    std::wstring title = buf;
    std::wstring lt = lower_wide(title);
    for (const auto& pat : bl_window_titles()) {
        if (lt.find(pat) != std::wstring::npos) {
            DWORD pid = 0;
            GetWindowThreadProcessId(hwnd, &pid);
            std::wstring key = L"win|" + pat + L"|" + std::to_wstring(pid) + L"|" + lt;
            if (reporter().seen_once(key)) {
                reporter().event(L"proc", L"JANELA_PROIBIDA",
                                 L"janela proibida: \"" + title + L"\" (pid " + std::to_wstring(pid) + L")", pid);
            }
            break;
        }
    }
    return TRUE;
}

void check_windows() {
    EnumWindows(enum_window_cb, 0);
}

} // namespace

void run_proc_watcher(const GuardOptions& opt, StopFlag& stop) {
    while (!stop.requested()) {
        check_processes();
        check_windows();
        if (opt.once) break;
        if (!sleep_interruptible(stop, opt.intervalMs)) break;
    }
}
