#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include "lab_map/pe_image.h"

// Relocacoes DIR64 para base remota (delta). Delta != 0 exige .reloc valido.
bool apply_relocations(std::vector<BYTE>& img, const PeInfo& info, ULONGLONG delta, std::wstring& err);
