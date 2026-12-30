#pragma once
#include <string>
#include <vector>
#include "lab_map/pe_image.h"

// Resolve a IAT da imagem montada via LoadLibraryA/GetProcAddress (so DLLs de
// sistema, cuja base e compartilhada entre processos). 0 ok; 7 LoadLibraryA; 8 import.
int resolve_imports(std::vector<BYTE>& img, const PeInfo& info, std::wstring& err);
