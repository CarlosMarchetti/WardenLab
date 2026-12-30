#include "lab_map/imports.h"
#include <cstdio>
#include <cstring>

namespace {

bool rva_ok(size_t rva, size_t need, size_t total) {
    return rva <= total && need <= total - rva;
}

bool cstr_ok(const std::vector<BYTE>& img, size_t rva) {
    return rva < img.size() && std::memchr(img.data() + rva, 0, img.size() - rva) != nullptr;
}

} // namespace

int resolve_imports(std::vector<BYTE>& img, const PeInfo& info, std::wstring& err) {
    if (!info.importRva) return 0;
    if (!rva_ok(info.importRva, sizeof(IMAGE_IMPORT_DESCRIPTOR), img.size())) {
        err = L"imports fora da imagem";
        return 8;
    }

    size_t maxDesc = info.importSize ? info.importSize / sizeof(IMAGE_IMPORT_DESCRIPTOR)
                                     : (img.size() - info.importRva) / sizeof(IMAGE_IMPORT_DESCRIPTOR);
    for (size_t di = 0; di < maxDesc; ++di) {
        auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
            img.data() + info.importRva + di * sizeof(IMAGE_IMPORT_DESCRIPTOR));
        if (!desc->Name) break;
        if (!cstr_ok(img, desc->Name)) {
            err = L"nome de modulo fora da imagem";
            return 8;
        }
        const char* modName = reinterpret_cast<const char*>(img.data() + desc->Name);
        HMODULE m = LoadLibraryA(modName);
        if (!m) {
            wchar_t buf[256];
            swprintf(buf, 256, L"LoadLibraryA(%hs) falhou: %lu", modName, GetLastError());
            err = buf;
            return 7;
        }

        const DWORD origRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        const DWORD iatRva = desc->FirstThunk;
        for (size_t idx = 0;; ++idx) {
            const size_t origOff = (size_t)origRva + idx * sizeof(IMAGE_THUNK_DATA64);
            const size_t iatOff = (size_t)iatRva + idx * sizeof(IMAGE_THUNK_DATA64);
            if (!rva_ok(origOff, sizeof(IMAGE_THUNK_DATA64), img.size()) ||
                !rva_ok(iatOff, sizeof(IMAGE_THUNK_DATA64), img.size())) {
                err = L"import fora da imagem";
                return 8;
            }
            auto* orig = reinterpret_cast<IMAGE_THUNK_DATA64*>(img.data() + origOff);
            if (!orig->u1.AddressOfData) break;
            auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(img.data() + iatOff);

            FARPROC fn = nullptr;
            if (IMAGE_SNAP_BY_ORDINAL64(orig->u1.Ordinal)) {
                fn = GetProcAddress(m, (LPCSTR)(ULONG_PTR)IMAGE_ORDINAL64(orig->u1.Ordinal));
            } else {
                const DWORD nameRva = (DWORD)orig->u1.AddressOfData;
                if (!rva_ok(nameRva, 2, img.size()) || !cstr_ok(img, (size_t)nameRva + 2)) {
                    err = L"import fora da imagem";
                    return 8;
                }
                auto* ibn = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(img.data() + nameRva);
                fn = GetProcAddress(m, (LPCSTR)ibn->Name);
            }
            if (!fn) {
                wchar_t buf[256];
                swprintf(buf, 256, L"import nao resolvido em %hs", modName);
                err = buf;
                return 8;
            }
            iat->u1.Function = (ULONGLONG)fn;
        }
    }
    return 0;
}
