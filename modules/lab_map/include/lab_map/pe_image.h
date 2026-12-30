#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct PeInfo {
    DWORD sizeOfImage = 0;
    DWORD sizeOfHeaders = 0;
    ULONGLONG preferredBase = 0;
    DWORD entryRva = 0;
    DWORD relocRva = 0;
    DWORD relocSize = 0;
    DWORD importRva = 0;
    DWORD importSize = 0;
};

bool read_file_bytes(const wchar_t* path, std::vector<BYTE>& out, std::wstring& err);
bool build_pe_image(const std::vector<BYTE>& file, std::vector<BYTE>& img, PeInfo& info, std::wstring& err);
void clear_pe_headers(std::vector<BYTE>& img, const PeInfo& info);
