#pragma once
#include <windows.h>

// CreateRemoteThread(LoadLibraryW). holdMs mantem os handles abertos para o watcher.
int inject_classic(DWORD pid, const wchar_t* dllPath, DWORD holdMs);
