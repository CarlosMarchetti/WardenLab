#include "guard/config.h"
#include "guard/strings.h"
#include <cstdio>
#include <cstdlib>
#include <cwchar>

void print_guard_usage() {
    wprintf(L"WardenLab guard_sim - simulador de anti-cheat\n\n");
    wprintf(L"Uso: guard_sim.exe [opcoes]\n");
    wprintf(L"  --target <pid>     PID do processo alvo (ex.: javaw.exe do TargetDummy)\n");
    wprintf(L"  --exe <nome.exe>   Resolve o PID pelo nome do executavel\n");
    wprintf(L"  --folder <pasta>   Ativa a vigia de pastas (ReadDirectoryChangesW)\n");
    wprintf(L"  --interval <ms>    Intervalo das voltas (padrao 1000)\n");
    wprintf(L"  --log <arquivo>    Grava o log tambem em arquivo\n");
    wprintf(L"  --once             Executa uma volta e sai\n");
    wprintf(L"  --handle-exclude <nome.exe>\n");
    wprintf(L"                     Nao reporta esse executavel no watcher de handle,\n");
    wprintf(L"                     mesmo com acesso de escrita ao alvo. Repetavel.\n");
    wprintf(L"                     Padrao: cmd.exe, conhost.exe, explorer.exe.\n");
    wprintf(L"  --no-input/--no-handle/--no-proc/--no-module/--no-thread/--no-folder\n");
}

ParseResult parse_guard_options(int argc, wchar_t** argv, GuardOptions& out) {
    ParseResult res;
    out.handleExclude = {
        L"cmd.exe",
        L"conhost.exe",
        L"explorer.exe",
    };
    for (int i = 1; i < argc; ++i) {
        const std::wstring a = argv[i];
        auto take_value = [&](std::wstring& dst) -> bool {
            if (i + 1 >= argc) {
                res.ok = false;
                res.exitCode = 1;
                res.error = L"falta valor para " + a;
                return false;
            }
            dst = argv[++i];
            return true;
        };
        if (a == L"--target") {
            std::wstring v;
            if (!take_value(v)) return res;
            out.targetPid = (DWORD)_wtoi(v.c_str());
        } else if (a == L"--exe") {
            if (!take_value(out.targetExe)) return res;
        } else if (a == L"--folder") {
            if (!take_value(out.folder)) return res;
        } else if (a == L"--interval") {
            std::wstring v;
            if (!take_value(v)) return res;
            out.intervalMs = (DWORD)_wtoi(v.c_str());
        } else if (a == L"--log") {
            if (!take_value(out.logPath)) return res;
        } else if (a == L"--once") {
            out.once = true;
        } else if (a == L"--no-input") {
            out.enableInput = false;
        } else if (a == L"--no-handle") {
            out.enableHandle = false;
        } else if (a == L"--no-proc") {
            out.enableProc = false;
        } else if (a == L"--no-module") {
            out.enableModule = false;
        } else if (a == L"--no-thread") {
            out.enableThread = false;
        } else if (a == L"--no-folder") {
            out.enableFolder = false;
        } else if (a == L"--handle-exclude") {
            std::wstring v;
            if (!take_value(v)) return res;
            out.handleExclude.push_back(lower_wide(v));
        } else if (a == L"--help" || a == L"-h") {
            res.help = true;
            res.exitCode = 0;
            return res;
        } else {
            res.ok = false;
            res.exitCode = 1;
            res.error = L"opcao desconhecida: " + a;
            return res;
        }
    }
    return res;
}
