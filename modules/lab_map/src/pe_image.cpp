#include "lab_map/pe_image.h"
#include <algorithm>
#include <cstring>

bool read_file_bytes(const wchar_t* path, std::vector<BYTE>& out, std::wstring& err) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        err = std::wstring(L"nao leu ") + path;
        return false;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (1LL << 30)) {
        CloseHandle(f);
        err = std::wstring(L"nao leu ") + path;
        return false;
    }
    out.resize((size_t)sz.QuadPart);
    DWORD got = 0;
    BOOL ok = ReadFile(f, out.data(), (DWORD)out.size(), &got, nullptr);
    CloseHandle(f);
    if (!ok || got != out.size()) {
        err = std::wstring(L"nao leu ") + path;
        return false;
    }
    return true;
}

bool build_pe_image(const std::vector<BYTE>& file, std::vector<BYTE>& img, PeInfo& info, std::wstring& err) {
    if (file.size() < sizeof(IMAGE_DOS_HEADER)) {
        err = L"arquivo curto";
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        err = L"sem MZ";
        return false;
    }
    if (dos->e_lfanew <= 0 || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > file.size()) {
        err = L"nao e PE64";
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        err = L"nao e PE64";
        return false;
    }

    const DWORD sizeOfImage = nt->OptionalHeader.SizeOfImage;
    const DWORD sizeOfHeaders = nt->OptionalHeader.SizeOfHeaders;
    if (!sizeOfImage || sizeOfImage > (64u << 20) || sizeOfHeaders > sizeOfImage) {
        err = L"tamanhos invalidos no PE";
        return false;
    }
    const size_t secTable = (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64);
    const size_t secBytes = (size_t)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (secTable + secBytes > file.size()) {
        err = L"tabela de secoes fora do arquivo";
        return false;
    }

    info = PeInfo{};
    info.sizeOfImage = sizeOfImage;
    info.sizeOfHeaders = sizeOfHeaders;
    info.preferredBase = nt->OptionalHeader.ImageBase;
    info.entryRva = nt->OptionalHeader.AddressOfEntryPoint;
    info.relocRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    info.relocSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
    info.importRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    info.importSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;

    img.assign(sizeOfImage, 0);
    std::memcpy(img.data(), file.data(), std::min<size_t>(sizeOfHeaders, file.size()));

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto& s = sec[i];
        if (!s.SizeOfRawData) continue;
        size_t dst = s.VirtualAddress;
        size_t src = s.PointerToRawData;
        size_t n = s.SizeOfRawData;
        if (dst >= sizeOfImage) continue;
        if (dst + n > sizeOfImage) n = sizeOfImage - dst;
        if (src >= file.size()) continue;
        if (src + n > file.size()) n = file.size() - src;
        std::memcpy(img.data() + dst, file.data() + src, n);
    }
    return true;
}

void clear_pe_headers(std::vector<BYTE>& img, const PeInfo& info) {
    if (img.empty()) return;
    std::memset(img.data(), 0, std::min<size_t>(info.sizeOfHeaders, img.size()));
}
