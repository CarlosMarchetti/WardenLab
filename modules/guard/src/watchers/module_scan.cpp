#include "guard/module_internal.h"
#include "guard/report.h"
#include "guard/strings.h"

namespace {

bool read_pe_image_size(HANDLE h, ULONG_PTR base, DWORD* sizeOut) {
    IMAGE_DOS_HEADER dos{};
    if (!ReadProcessMemory(h, (LPCVOID)base, &dos, sizeof(dos), nullptr)) return false;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || dos.e_lfanew > 0x2000) return false;
    DWORD sig = 0;
    if (!ReadProcessMemory(h, (LPCVOID)(base + (ULONG_PTR)dos.e_lfanew), &sig, sizeof(sig), nullptr)) return false;
    if (sig != IMAGE_NT_SIGNATURE) return false;
    WORD magic = 0;
    if (!ReadProcessMemory(h, (LPCVOID)(base + dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER)),
                           &magic, 2, nullptr)) return false;
    if (magic != 0x10b && magic != 0x20b) return false;
    DWORD soi = 0;
    ReadProcessMemory(h, (LPCVOID)(base + dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + 56),
                      &soi, 4, nullptr);
    if (sizeOut) *sizeOut = soi;
    return soi >= 0x1000 && soi <= 0x10000000;
}

} // namespace

void scan_memory_for_hidden(HANDLE h, DWORD pid, const std::set<ULONG_PTR>& modBases) {
    MEMORY_BASIC_INFORMATION mbi{};
    ULONG_PTR addr = 0;
    while (VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        ULONG_PTR next = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        if (mbi.State == MEM_COMMIT && mbi.AllocationBase) {
            ULONG_PTR allocBase = (ULONG_PTR)mbi.AllocationBase;
            if (mbi.Type == MEM_IMAGE) {
                if (!modBases.count(allocBase)) {
                    DWORD soi = 0;
                    if (read_pe_image_size(h, allocBase, &soi)) {
                        if (reporter().seen_once(L"hiddenimg|" + std::to_wstring(allocBase))) {
                            reporter().event(L"module", L"DLL_ESCONDIDA_DA_LISTA",
                                             L"imagem fora da lista de modulos em " + hex_ptr(allocBase), pid);
                        }
                    }
                }
            } else if (mbi.Type == MEM_PRIVATE) {
                DWORD soi = 0;
                if (read_pe_image_size(h, allocBase, &soi)) {
                    if (reporter().seen_once(L"manualmap|" + std::to_wstring(allocBase))) {
                        reporter().event(L"module", L"DLL_CARREGADA_A_MAO",
                                         L"DLL mapeada a mao (MZ/PE em memoria privada) em " + hex_ptr(allocBase) +
                                         L" SizeOfImage=" + std::to_wstring(soi), pid);
                    }
                }
            }
        }
        addr = next;
    }
}
