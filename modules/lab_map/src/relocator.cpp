#include "lab_map/relocator.h"
#include <cstdio>

bool apply_relocations(std::vector<BYTE>& img, const PeInfo& info, ULONGLONG delta, std::wstring& err) {
    if (delta == 0) return true;
    if (!info.relocRva || !info.relocSize) {
        wchar_t buf[96];
        swprintf(buf, 96, L"sem relocs e base diferente (delta=0x%llX)", (unsigned long long)delta);
        err = buf;
        return false;
    }
    if ((size_t)info.relocRva >= img.size() ||
        (size_t)info.relocRva + info.relocSize > img.size()) {
        err = L"relocs fora da imagem";
        return false;
    }

    BYTE* p = img.data() + info.relocRva;
    BYTE* end = p + info.relocSize;
    while (p + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        auto* blk = reinterpret_cast<IMAGE_BASE_RELOCATION*>(p);
        if (!blk->SizeOfBlock) break;
        if (p + blk->SizeOfBlock > end) break;
        DWORD cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        WORD* e = reinterpret_cast<WORD*>(p + sizeof(IMAGE_BASE_RELOCATION));
        for (DWORD i = 0; i < cnt; ++i) {
            WORD type = e[i] >> 12;
            WORD off = e[i] & 0x0FFF;
            if (type == IMAGE_REL_BASED_DIR64) {
                size_t at = (size_t)blk->VirtualAddress + off;
                if (at + sizeof(ULONGLONG) > img.size()) {
                    err = L"reloc fora da imagem";
                    return false;
                }
                *reinterpret_cast<ULONGLONG*>(img.data() + at) += delta;
            }
        }
        p += blk->SizeOfBlock;
    }
    return true;
}
