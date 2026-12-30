#include "injector/cli.h"
#include <cstdio>
#include <cstdlib>
#include <cwchar>

void print_classic_usage() {
    fwprintf(stderr, L"uso: injector.exe <pid> <dll> [--hold-ms N]\n");
}

void print_shellcode_usage() {
    fwprintf(stderr, L"uso: sc_injector.exe <pid> [--hold-ms N]\n");
}

namespace {

bool parse_tail(int argc, wchar_t** argv, int from, DWORD& holdMs) {
    for (int i = from; i < argc; ++i) {
        if (wcscmp(argv[i], L"--hold-ms") == 0 && i + 1 < argc) {
            holdMs = (DWORD)_wtoi(argv[++i]);
        } else {
            return false;
        }
    }
    return true;
}

} // namespace

InjectArgs parse_classic_args(int argc, wchar_t** argv) {
    InjectArgs a;
    if (argc < 3) {
        a.ok = false;
        return a;
    }
    a.pid = (DWORD)_wtoi(argv[1]);
    a.dllPath = argv[2];
    a.ok = parse_tail(argc, argv, 3, a.holdMs);
    return a;
}

InjectArgs parse_shellcode_args(int argc, wchar_t** argv) {
    InjectArgs a;
    if (argc < 2) {
        a.ok = false;
        return a;
    }
    a.pid = (DWORD)_wtoi(argv[1]);
    a.ok = parse_tail(argc, argv, 2, a.holdMs);
    return a;
}
