// Testes unitarios do lab_map: PE64, relocacao DIR64, stub x64 e leitura de arquivo.
#include "lab_map/pe_image.h"
#include "lab_map/relocator.h"
#include "lab_map/stub.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            ++g_fails;                                                           \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);          \
        }                                                                        \
    } while (0)

namespace {

constexpr ULONGLONG kPref = 0x180000000ULL;
constexpr ULONGLONG kPtrValue = 0x180001234ULL;

// PE64 sintetico: .text (0x1000) e .reloc (0x2000), bloco DIR64 em 0x1020.
std::vector<BYTE> make_pe64(DWORD sizeOfImage = 0x3000, DWORD sizeOfHeaders = 0x200) {
    std::vector<BYTE> f(0x600, 0);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(f.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(f.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = kPref;
    nt->OptionalHeader.SizeOfImage = sizeOfImage;
    nt->OptionalHeader.SizeOfHeaders = sizeOfHeaders;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    auto& rel = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    rel.VirtualAddress = 0x2000;
    rel.Size = 12;

    auto* sec = IMAGE_FIRST_SECTION(nt);
    std::memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = 0x200;
    sec[0].VirtualAddress = 0x1000;
    sec[0].SizeOfRawData = 0x200;
    sec[0].PointerToRawData = 0x200;
    std::memcpy(sec[1].Name, ".reloc", 6);
    sec[1].Misc.VirtualSize = 0x200;
    sec[1].VirtualAddress = 0x2000;
    sec[1].SizeOfRawData = 0x200;
    sec[1].PointerToRawData = 0x400;

    for (size_t i = 0; i < 0x200; ++i) f[0x200 + i] = (BYTE)(0x40 + (i & 0x3F));
    const ULONGLONG ptr = kPtrValue;
    std::memcpy(f.data() + 0x220, &ptr, sizeof(ptr));

    auto* blk = reinterpret_cast<IMAGE_BASE_RELOCATION*>(f.data() + 0x400);
    blk->VirtualAddress = 0x1000;
    blk->SizeOfBlock = 12;
    WORD* e = reinterpret_cast<WORD*>(f.data() + 0x400 + sizeof(IMAGE_BASE_RELOCATION));
    e[0] = (WORD)((IMAGE_REL_BASED_DIR64 << 12) | 0x20);
    e[1] = 0; // IMAGE_REL_BASED_ABSOLUTE (padding)
    return f;
}

bool build_ok(const std::vector<BYTE>& file, std::vector<BYTE>& img, PeInfo& info) {
    std::wstring err;
    return build_pe_image(file, img, info, err);
}

} // namespace

static void test_build_pe_image() {
    auto file = make_pe64();
    std::vector<BYTE> img;
    PeInfo info;
    std::wstring err;
    CHECK(build_pe_image(file, img, info, err));
    CHECK(err.empty());
    CHECK(info.sizeOfImage == 0x3000);
    CHECK(info.sizeOfHeaders == 0x200);
    CHECK(info.preferredBase == kPref);
    CHECK(info.entryRva == 0x1000);
    CHECK(info.relocRva == 0x2000);
    CHECK(info.relocSize == 12);
    CHECK(img.size() == 0x3000);
    CHECK(std::memcmp(img.data(), file.data(), 0x200) == 0);
    CHECK(img[0x1000] == file[0x200]);
    CHECK(img[0x11FF] == file[0x3FF]);
    CHECK(img[0x1200] == 0);
    ULONGLONG v = 0;
    std::memcpy(&v, img.data() + 0x1020, sizeof(v));
    CHECK(v == kPtrValue);

    clear_pe_headers(img, info);
    bool headersZero = true;
    for (size_t i = 0; i < 0x200; ++i) {
        if (img[i] != 0) headersZero = false;
    }
    CHECK(headersZero);
    CHECK(img[0x1000] == file[0x200]);
    CHECK(img.size() == 0x3000);
}

static void test_build_pe_rejects() {
    std::vector<BYTE> img;
    PeInfo info;
    std::wstring err;

    {
        std::vector<BYTE> bad(0x100, 0);
        CHECK(!build_pe_image(bad, img, info, err));
        CHECK(!err.empty());
    }
    {
        auto f = make_pe64();
        reinterpret_cast<IMAGE_DOS_HEADER*>(f.data())->e_magic = 0;
        CHECK(!build_pe_image(f, img, info, err));
    }
    {
        auto f = make_pe64();
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(f.data() + 0x80);
        nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
        CHECK(!build_pe_image(f, img, info, err));
    }
    {
        auto f = make_pe64(0, 0x200);
        CHECK(!build_pe_image(f, img, info, err));
    }
    {
        auto f = make_pe64();
        f.resize(0x80 + sizeof(IMAGE_NT_HEADERS64) + 8);
        CHECK(!build_pe_image(f, img, info, err));
    }
    {
        auto f = make_pe64(0x3000, 0x4000); // headers maiores que a imagem
        CHECK(!build_pe_image(f, img, info, err));
    }
}

static void test_relocations() {
    auto file = make_pe64();
    std::vector<BYTE> img;
    PeInfo info;
    CHECK(build_ok(file, img, info));
    std::wstring err;
    CHECK(apply_relocations(img, info, 0, err));
    ULONGLONG v = 0;
    std::memcpy(&v, img.data() + 0x1020, sizeof(v));
    CHECK(v == kPtrValue);

    const ULONGLONG delta = 0x80000000ULL;
    CHECK(apply_relocations(img, info, delta, err));
    std::memcpy(&v, img.data() + 0x1020, sizeof(v));
    CHECK(v == kPtrValue + delta);
    CHECK(img[0x1028] == file[0x228]);
    CHECK(img[0x1028] == (BYTE)(0x40 + (0x28 & 0x3F)));

    auto file2 = make_pe64();
    std::vector<BYTE> img2;
    PeInfo info2;
    CHECK(build_ok(file2, img2, info2));
    PeInfo noRel = info2;
    noRel.relocRva = 0;
    noRel.relocSize = 0;
    err.clear();
    CHECK(apply_relocations(img2, info2, 0, err));
    CHECK(!apply_relocations(img2, noRel, 0x1000, err));
    CHECK(!err.empty());

    PeInfo outRel = info2;
    outRel.relocRva = 0x9000;
    outRel.relocSize = 12;
    CHECK(!apply_relocations(img2, outRel, 0x1000, err));

    auto file3 = make_pe64();
    std::vector<BYTE> img3;
    PeInfo info3;
    CHECK(build_ok(file3, img3, info3));
    auto* blk = reinterpret_cast<IMAGE_BASE_RELOCATION*>(const_cast<BYTE*>(img3.data()) + 0x2000);
    blk->VirtualAddress = 0x2FF0;
    WORD* e = reinterpret_cast<WORD*>(img3.data() + 0x2000 + sizeof(IMAGE_BASE_RELOCATION));
    e[0] = (WORD)((IMAGE_REL_BASED_DIR64 << 12) | 0x0FF8);
    err.clear();
    CHECK(!apply_relocations(img3, info3, 0x1000, err));
    CHECK(!err.empty());
}

static void test_stub() {
    CHECK(kStubSize == 0x1000);
    CHECK(kStubFlagOffset == 0x800);
    CHECK(kStubFlagMarker == 0x80000000u);
    CHECK(kStubFlagOffset + 4 <= kStubSize);

    const ULONGLONG base = 0x1122334455667788ULL;
    const ULONGLONG entry = 0x2233445566778899ULL;
    const ULONGLONG flag = 0x33445566778899AAULL;
    std::vector<BYTE> sc = build_entry_stub(base, entry, flag);
    CHECK(sc.size() == 62);
    CHECK(sc.size() <= kStubFlagOffset);
    CHECK(sc[0] == 0x49 && sc[1] == 0x89 && sc[2] == 0xE3);            // mov r11, rsp
    CHECK(sc[3] == 0x48 && sc[4] == 0x83 && sc[5] == 0xE4 && sc[6] == 0xF0); // and rsp,-16
    CHECK(sc[7] == 0x48 && sc[8] == 0x83 && sc[9] == 0xEC && sc[10] == 0x30); // sub rsp,0x30
    CHECK(sc[11] == 0x48 && sc[12] == 0xB9);                           // mov rcx, base
    ULONGLONG v = 0;
    std::memcpy(&v, sc.data() + 13, 8);
    CHECK(v == base);
    CHECK(sc[21] == 0xBA);                                             // mov edx, 1
    DWORD one = 0;
    std::memcpy(&one, sc.data() + 22, 4);
    CHECK(one == 1);
    CHECK(sc[26] == 0x45 && sc[27] == 0x31 && sc[28] == 0xC0);         // xor r8d,r8d
    CHECK(sc[29] == 0x48 && sc[30] == 0xB8);                           // mov rax, entry
    std::memcpy(&v, sc.data() + 31, 8);
    CHECK(v == entry);
    CHECK(sc[39] == 0xFF && sc[40] == 0xD0);                           // call rax
    CHECK(sc[41] == 0x0D && sc[42] == 0x00 && sc[43] == 0x00 &&
          sc[44] == 0x00 && sc[45] == 0x80);                           // or eax, marker
    CHECK(sc[46] == 0x89 && sc[47] == 0xC1);                           // mov ecx, eax
    CHECK(sc[48] == 0x48 && sc[49] == 0xBA);                           // mov rdx, flagAddr
    std::memcpy(&v, sc.data() + 50, 8);
    CHECK(v == flag);
    CHECK(sc[58] == 0x89 && sc[59] == 0x0A);                           // mov [rdx], ecx
    CHECK(sc[60] == 0xEB && sc[61] == 0xFE);                           // jmp $
}

static void test_read_file_bytes() {
    std::vector<BYTE> out;
    std::wstring err;
    CHECK(!read_file_bytes(L"Z:\\warden\\nao_existe.dll", out, err));
    CHECK(!err.empty());
}

int main() {
    test_build_pe_image();
    test_build_pe_rejects();
    test_relocations();
    test_stub();
    test_read_file_bytes();
    std::printf("test_lab_map_pe: %d checks, %d falhas\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
