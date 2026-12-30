#pragma once
#include <windows.h>
#include <string>

std::string to_utf8(const std::wstring& w);
std::wstring lower_wide(std::wstring s);
bool starts_with_ci(const std::wstring& s, const std::wstring& prefix);
std::wstring hex_ptr(UINT_PTR v);
