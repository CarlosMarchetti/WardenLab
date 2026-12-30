#pragma once
#include <windows.h>
#include <cstddef>
#include <vector>

constexpr size_t kStubSize = 0x1000;
constexpr size_t kStubFlagOffset = 0x800;
constexpr DWORD kStubFlagMarker = 0x80000000u;

// Stub x64: chama entry(base, DLL_PROCESS_ATTACH, nullptr), grava
// 0x80000000 | retorno em flagAddr e termina em jmp $.
std::vector<BYTE> build_entry_stub(ULONGLONG base, ULONGLONG entry, ULONGLONG flagAddr);
