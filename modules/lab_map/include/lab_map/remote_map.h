#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include "lab_map/pe_image.h"

struct RemoteMapResult {
    void* base = nullptr;
    void* stub = nullptr;
    ULONGLONG entry = 0;
    ULONGLONG flagAddr = 0;
};

// Mapeia imagem + stub no alvo e fecha o handle de escrita antes de retornar.
// 0 ok; 4 OpenProcess; 5 alloc imagem; 6 relocs; 7 LoadLibraryA; 8 import;
// 9 write imagem; 10 alloc stub; 11 write stub.
int map_image_remote(DWORD pid, const PeInfo& info, std::vector<BYTE> img,
                     RemoteMapResult& out, std::wstring& err);
