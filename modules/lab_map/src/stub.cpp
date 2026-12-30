#include "lab_map/stub.h"
#include <cstring>

namespace {

void put(std::vector<BYTE>& v, const void* p, size_t n) {
    const BYTE* b = reinterpret_cast<const BYTE*>(p);
    v.insert(v.end(), b, b + n);
}

void put8(std::vector<BYTE>& v, BYTE b) {
    v.push_back(b);
}

} // namespace

std::vector<BYTE> build_entry_stub(ULONGLONG base, ULONGLONG entry, ULONGLONG flagAddr) {
    std::vector<BYTE> sc;
    sc.reserve(64);

    // Stub x64 (62 bytes):
    //   mov r11, rsp ; and rsp, -16 ; sub rsp, 0x30
    //   mov rcx, base ; mov edx, 1 (DLL_PROCESS_ATTACH) ; xor r8d, r8d
    //   mov rax, entry ; call rax
    //   or eax, 0x80000000 ; mov ecx, eax ; mov rdx, flagAddr ; mov [rdx], ecx
    //   jmp $
    put8(sc, 0x49); put8(sc, 0x89); put8(sc, 0xE3);                   // mov r11, rsp
    put8(sc, 0x48); put8(sc, 0x83); put8(sc, 0xE4); put8(sc, 0xF0);   // and rsp, -16
    put8(sc, 0x48); put8(sc, 0x83); put8(sc, 0xEC); put8(sc, 0x30);   // sub rsp, 0x30
    put8(sc, 0x48); put8(sc, 0xB9); put(sc, &base, 8);                // mov rcx, base
    put8(sc, 0xBA); DWORD attach = 1; put(sc, &attach, 4);            // mov edx, 1
    put8(sc, 0x45); put8(sc, 0x31); put8(sc, 0xC0);                   // xor r8d, r8d
    put8(sc, 0x48); put8(sc, 0xB8); put(sc, &entry, 8);               // mov rax, entry
    put8(sc, 0xFF); put8(sc, 0xD0);                                   // call rax
    put8(sc, 0x0D); put8(sc, 0x00); put8(sc, 0x00); put8(sc, 0x00); put8(sc, 0x80);
    put8(sc, 0x89); put8(sc, 0xC1);                                   // mov ecx, eax
    put8(sc, 0x48); put8(sc, 0xBA); put(sc, &flagAddr, 8);            // mov rdx, flagAddr
    put8(sc, 0x89); put8(sc, 0x0A);                                   // mov [rdx], ecx
    put8(sc, 0xEB); put8(sc, 0xFE);                                   // jmp $
    return sc;
}
