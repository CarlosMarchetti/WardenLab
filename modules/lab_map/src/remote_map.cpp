#include "lab_map/remote_map.h"
#include "lab_map/imports.h"
#include "lab_map/relocator.h"
#include "lab_map/stub.h"
#include <cstdio>

namespace {

std::wstring win32_error(const wchar_t* what, DWORD code) {
    wchar_t buf[160];
    swprintf(buf, 160, L"%ls: %lu", what, code);
    return buf;
}

std::wstring process_error(DWORD pid, DWORD code) {
    wchar_t buf[160];
    swprintf(buf, 160, L"OpenProcess(%lu) falhou: %lu", pid, code);
    return buf;
}

} // namespace

int map_image_remote(DWORD pid, const PeInfo& info, std::vector<BYTE> img,
                     RemoteMapResult& out, std::wstring& err) {
    HANDLE h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) {
        err = process_error(pid, GetLastError());
        return 4;
    }

    void* remote = VirtualAllocEx(h, (LPVOID)info.preferredBase, info.sizeOfImage,
                                  MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!remote) {
        remote = VirtualAllocEx(h, nullptr, info.sizeOfImage,
                                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    }
    if (!remote) {
        err = win32_error(L"VirtualAllocEx falhou", GetLastError());
        CloseHandle(h);
        return 5;
    }

    const ULONGLONG delta = (ULONGLONG)remote - info.preferredBase;
    if (!apply_relocations(img, info, delta, err)) {
        CloseHandle(h);
        return 6;
    }
    const int impStatus = resolve_imports(img, info, err);
    if (impStatus != 0) {
        CloseHandle(h);
        return impStatus;
    }
    clear_pe_headers(img, info);

    if (!WriteProcessMemory(h, remote, img.data(), img.size(), nullptr)) {
        err = win32_error(L"WriteProcessMemory(imagem) falhou", GetLastError());
        CloseHandle(h);
        return 9;
    }

    void* stub = VirtualAllocEx(h, nullptr, kStubSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!stub) {
        err = win32_error(L"VirtualAllocEx(stub) falhou", GetLastError());
        CloseHandle(h);
        return 10;
    }

    const ULONGLONG entry = (ULONGLONG)remote + info.entryRva;
    const ULONGLONG flagAddr = (ULONGLONG)stub + kStubFlagOffset;
    std::vector<BYTE> sc = build_entry_stub((ULONGLONG)remote, entry, flagAddr);
    if (!WriteProcessMemory(h, stub, sc.data(), sc.size(), nullptr)) {
        err = win32_error(L"WriteProcessMemory(stub) falhou", GetLastError());
        CloseHandle(h);
        return 11;
    }

    CloseHandle(h);

    out.base = remote;
    out.stub = stub;
    out.entry = entry;
    out.flagAddr = flagAddr;
    return 0;
}
