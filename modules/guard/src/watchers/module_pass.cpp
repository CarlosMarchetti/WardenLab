#include "guard/watcher.h"
#include "guard/blacklist.h"
#include "guard/module_internal.h"
#include "guard/report.h"
#include "guard/strings.h"
#include "guard/target.h"
#include "guard/wait.h"
#include <set>
#include <string>
#include <vector>

namespace {

void module_pass(const GuardOptions& opt) {
    DWORD pid = opt.targetPid;
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) {
        if (reporter().seen_once(L"mod|openfail|" + std::to_wstring(pid))) {
            reporter().event(L"module", L"PROCESSO_INACESSIVEL",
                             L"nao deu para abrir o processo do jogo; vigia desligada nesta sessao", pid);
        }
        return;
    }

    auto mods = enum_modules_toolhelp(pid);
    std::set<ULONG_PTR> modBases;
    wchar_t windirBuf[MAX_PATH]{};
    GetWindowsDirectoryW(windirBuf, MAX_PATH);
    std::wstring windir = lower_wide(windirBuf);
    if (!windir.empty() && windir.back() != L'\\') windir += L'\\';

    wchar_t mainBuf[MAX_PATH]{};
    DWORD mainLen = MAX_PATH;
    std::wstring mainExe;
    if (QueryFullProcessImageNameW(h, 0, mainBuf, &mainLen)) mainExe = lower_wide(mainBuf);

    for (const auto& m : mods) {
        modBases.insert((ULONG_PTR)m.base);
        std::wstring lname = lower_wide(m.name);

        for (const auto& bad : bl_dlls()) {
            if (lname == bad) {
                if (reporter().seen_once(L"dll|trapaca|" + lname + L"|" + std::to_wstring((ULONG_PTR)m.base))) {
                    reporter().event(L"module", L"DLL_DE_TRAPACA",
                                     L"DLL de trapaca carregada no jogo: " + m.name + L" [" + m.path + L"]", pid);
                }
                break;
            }
        }
        for (const auto& k : bl_kernel_substrings()) {
            if (lname.find(k) != std::wstring::npos) {
                if (reporter().seen_once(L"dll|kernel|" + lname + L"|" + std::to_wstring((ULONG_PTR)m.base))) {
                    reporter().event(L"module", L"DLL_DE_TRAPACA",
                                     L"modulo de driver suspeito no jogo: " + m.name, pid);
                }
                break;
            }
        }

        if (starts_with_ci(m.path, windir)) continue;
        if (!mainExe.empty() && lower_wide(m.path) == mainExe) continue;

        SigInfo sig = verify_cached(m.path);
        if (!sig.verified) {
            if (reporter().seen_once(L"dll|semass|" + m.path)) {
                reporter().event(L"module", L"DLL_SEM_ASSINATURA",
                                 L"DLL sem assinatura no jogo: " + m.name + L" [" + m.path + L"]", pid);
            }
        } else if (!signer_allowed(sig.signer)) {
            if (reporter().seen_once(L"dll|edtor|" + m.path)) {
                reporter().event(L"module", L"DLL_DE_EDITOR_DESCONHECIDO",
                                 L"DLL de editor desconhecido no jogo: " + m.name + L" signer=" + sig.signer, pid);
            }
        }
    }

    scan_memory_for_hidden(h, pid, modBases);
    CloseHandle(h);
}

} // namespace

void run_module_watcher(const GuardOptions& opt, StopFlag& stop) {
    while (!stop.requested()) {
        module_pass(opt);
        if (opt.once) break;
        if (!sleep_interruptible(stop, opt.intervalMs)) break;
    }
}
