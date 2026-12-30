#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct ModRecord {
    std::wstring name;
    std::wstring path;
    void* base = nullptr;
    DWORD size = 0;
};

std::vector<ModRecord> enum_modules_toolhelp(DWORD pid);
DWORD find_pid_by_exe(const std::wstring& exe);
