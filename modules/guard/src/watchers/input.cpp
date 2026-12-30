#include "guard/watcher.h"
#include "guard/report.h"
#include <deque>
#include <mutex>
#include <atomic>

namespace {

std::atomic<DWORD> g_inputTargetPid{0};
std::mutex g_inj_mtx;
std::deque<ULONGLONG> g_inj;
ULONGLONG g_lastLog = 0;

void on_injected(const wchar_t* kind) {
    DWORD fgPid = 0;
    HWND fg = GetForegroundWindow();
    if (fg) GetWindowThreadProcessId(fg, &fgPid);
    DWORD target = g_inputTargetPid.load();
    if (target == 0 || fgPid != target) return;
    ULONGLONG now = GetTickCount64();
    std::lock_guard<std::mutex> lk(g_inj_mtx);
    g_inj.push_back(now);
    while (!g_inj.empty() && now - g_inj.front() > 10000) g_inj.pop_front();
    if (now - g_lastLog >= 1000) {
        g_lastLog = now;
        reporter().event(L"input", L"ENTRADA_INJETADA",
                         std::wstring(kind) + L": entradas injetadas nos ultimos 10 s: " +
                         std::to_wstring(g_inj.size()), target);
    }
}

LRESULT CALLBACK mouse_proc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION) {
        auto* ms = reinterpret_cast<MSLLHOOKSTRUCT*>(lParam);
        if (ms->flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) on_injected(L"mouse");
    }
    return CallNextHookEx(nullptr, nCode, wParam, lParam);
}

LRESULT CALLBACK key_proc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION) {
        auto* kb = reinterpret_cast<KBDLLHOOKSTRUCT*>(lParam);
        if (kb->flags & LLKHF_INJECTED) on_injected(L"teclado");
    }
    return CallNextHookEx(nullptr, nCode, wParam, lParam);
}

} // namespace

void run_input_watcher(const GuardOptions& opt, StopFlag& stop) {
    g_inputTargetPid.store(opt.targetPid);
    HMODULE hmod = GetModuleHandleW(nullptr);
    HHOOK mh = SetWindowsHookExW(WH_MOUSE_LL, mouse_proc, hmod, 0);
    HHOOK kh = SetWindowsHookExW(WH_KEYBOARD_LL, key_proc, hmod, 0);
    if (!mh || !kh) {
        reporter().event(L"input", L"SEM_HOOK",
                         L"nao deu para ligar a vigia de entrada (hook); segue sem ela");
    }
    MSG msg;
    while (!stop.requested()) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(20);
    }
    if (mh) UnhookWindowsHookEx(mh);
    if (kh) UnhookWindowsHookEx(kh);
}
