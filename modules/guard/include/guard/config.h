#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct GuardOptions {
    DWORD targetPid = 0;
    std::wstring targetExe;
    std::wstring folder;
    DWORD intervalMs = 1000;
    bool enableProc = true;
    bool enableModule = true;
    bool enableThread = true;
    bool enableHandle = true;
    bool enableInput = true;
    bool enableFolder = true;
    bool once = false;
    std::wstring logPath;
    // Executaveis (minusculos) ignorados pelo watcher de handle.
    std::vector<std::wstring> handleExclude;
};

struct ParseResult {
    bool ok = true;
    bool help = false;
    int exitCode = 0;
    std::wstring error;
};

void print_guard_usage();
ParseResult parse_guard_options(int argc, wchar_t** argv, GuardOptions& out);
