#pragma once
#include <windows.h>
#include <set>
#include <string>

// Interface interna compartilhada por module_pass, module_signature e module_scan.
struct SigInfo {
    bool verified = false;
    std::wstring signer;
};

SigInfo verify_cached(const std::wstring& path);
bool signer_allowed(const std::wstring& signer);
void scan_memory_for_hidden(HANDLE h, DWORD pid, const std::set<ULONG_PTR>& modBases);
