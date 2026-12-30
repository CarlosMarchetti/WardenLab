#include "guard/config.h"
#include "guard/report.h"
#include "guard/target.h"
#include "guard/wait.h"
#include "guard/watcher.h"
#include <cstdio>
#include <thread>
#include <vector>

static StopFlag* g_stop = nullptr;

static BOOL WINAPI ctrl_handler(DWORD) {
    if (g_stop) g_stop->request();
    return TRUE;
}

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    GuardOptions opt;

    ParseResult pr = parse_guard_options(argc, argv, opt);
    if (pr.help) {
        print_guard_usage();
        return pr.exitCode;
    }
    if (!pr.ok) {
        fwprintf(stderr, L"%ls\n", pr.error.c_str());
        print_guard_usage();
        return pr.exitCode ? pr.exitCode : 1;
    }

    if (opt.targetPid == 0 && !opt.targetExe.empty()) {
        opt.targetPid = find_pid_by_exe(opt.targetExe);
        if (opt.targetPid == 0) {
            fwprintf(stderr, L"nao achei o processo '%ls'\n", opt.targetExe.c_str());
            return 2;
        }
    }

    if (opt.intervalMs < 100) opt.intervalMs = 100;
    reporter().open(opt.logPath);
    StopFlag stop;
    g_stop = &stop;
    SetConsoleCtrlHandler(ctrl_handler, TRUE);

    wprintf(L"=== WardenLab guard_sim ===\n");
    if (opt.targetPid) wprintf(L"alvo: pid %lu\n", opt.targetPid);
    else wprintf(L"alvo: (nenhum) - apenas proc/janelas/wine\n");
    if (!opt.folder.empty()) wprintf(L"pasta vigiada: %ls\n", opt.folder.c_str());
    wprintf(L"intervalo: %lu ms\n\n", opt.intervalMs);

    run_wine_check(opt, stop);
    if (!opt.enableFolder) opt.folder.clear();

    std::vector<std::thread> threads;
    if (opt.enableProc) {
        threads.emplace_back([&opt, &stop] { run_proc_watcher(opt, stop); });
    }
    if (opt.targetPid) {
        if (opt.enableModule) threads.emplace_back([&opt, &stop] { run_module_watcher(opt, stop); });
        if (opt.enableThread) threads.emplace_back([&opt, &stop] { run_thread_watcher(opt, stop); });
        if (opt.enableHandle) threads.emplace_back([&opt, &stop] { run_handle_watcher(opt, stop); });
        if (opt.enableInput && !opt.once) threads.emplace_back([&opt, &stop] { run_input_watcher(opt, stop); });
    }
    if (!opt.folder.empty() && !opt.once) {
        threads.emplace_back([&opt, &stop] { run_folder_watcher(opt, stop); });
    }

    if (opt.once) {
        for (auto& t : threads) {
            if (t.joinable()) t.join();
        }
        reporter().close();
        return 0;
    }

    while (!stop.requested()) Sleep(200);
    stop.request();
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    reporter().close();
    return 0;
}
