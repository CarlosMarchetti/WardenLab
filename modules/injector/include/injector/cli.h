#pragma once
#include <windows.h>

struct InjectArgs {
    DWORD pid = 0;
    const wchar_t* dllPath = nullptr;
    DWORD holdMs = 0;
    bool ok = true;
};

InjectArgs parse_classic_args(int argc, wchar_t** argv);
InjectArgs parse_shellcode_args(int argc, wchar_t** argv);

void print_classic_usage();
void print_shellcode_usage();
