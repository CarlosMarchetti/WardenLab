#include "lab_map/hijack.h"
#include "lab_map/pe_image.h"
#include "lab_map/remote_map.h"
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <string>
#include <utility>
#include <tlhelp32.h>
#include <sys/stat.h>

// lab_map: manual mapping + execucao do entrypoint sem LoadLibrary.
// Exit codes 0..17 no README.
static DWORD find_pid_by_exe(const wchar_t* exeName) {
    std::wstring want = exeName;
    for (auto& c : want) c = static_cast<wchar_t>(towlower(c));
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            std::wstring s = pe.szExeFile;
            for (auto& c : s) c = static_cast<wchar_t>(towlower(c));
            if (s == want) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool resolve_dll_path(const wchar_t* input, std::wstring& outAbsPath) {
    wchar_t absBuf[MAX_PATH];
    DWORD len = GetFullPathNameW(input, MAX_PATH, absBuf, nullptr);
    if (len == 0 || len > MAX_PATH) return false;
    outAbsPath = absBuf;

    struct _stat st;
    if (_wstat(outAbsPath.c_str(), &st) != 0) return false;
    return true;
}

static void usage() {
    fwprintf(stderr, L"uso: lab_map.exe [--pid <PID>] [--exe <nome.exe>] [--tid <TID>] <dll>\n");
    fwprintf(stderr, L"   (sem --pid/--exe: tenta descobrir java.exe/javaw.exe automaticamente)\n");
}

int wmain(int argc, wchar_t** argv) {
    DWORD pid = 0;
    DWORD tidArg = 0;
    const wchar_t* dllPath = nullptr;
    std::wstring exeName;

    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--pid") == 0 && i + 1 < argc) {
            pid = (DWORD)_wtoi(argv[++i]);
        } else if (wcscmp(argv[i], L"--tid") == 0 && i + 1 < argc) {
            tidArg = (DWORD)_wtoi(argv[++i]);
        } else if (wcscmp(argv[i], L"--exe") == 0 && i + 1 < argc) {
            exeName = argv[++i];
        } else if (!pid && argv[i][0] != L'-') {
            pid = (DWORD)_wtoi(argv[i]); // primeiro argumento posicional = PID
        } else if (!dllPath) {
            dllPath = argv[i];
        } else {
            fwprintf(stderr, L"opcao desconhecida: %ls\n", argv[i]);
            usage();
            return 1;
        }
    }

    if (!dllPath) {
        usage();
        return 1;
    }

    std::wstring dllAbsPath;
    if (!resolve_dll_path(dllPath, dllAbsPath)) {
        fwprintf(stderr, L"DLL nao encontrada ou caminho invalido: %ls\n", dllPath);
        return 2;
    }
    wprintf(L"DLL: %ls\n", dllAbsPath.c_str());

    if (!pid && !exeName.empty()) pid = find_pid_by_exe(exeName.c_str());
    if (!pid) {
        pid = find_pid_by_exe(L"java.exe");
        if (!pid) pid = find_pid_by_exe(L"javaw.exe");
        if (!pid) {
            fwprintf(stderr, L"nao consegui descobrir o PID do java.exe/javaw.exe.\n");
            fwprintf(stderr, L"   use: lab_map.exe --pid <PID> <dll>\n");
            return 1;
        }
        wprintf(L"PID descoberto automaticamente: %lu\n", pid);
    }

    // 1. Le a DLL e monta a imagem PE64 em memoria.
    std::vector<BYTE> file;
    std::wstring err;
    if (!read_file_bytes(dllAbsPath.c_str(), file, err)) {
        fwprintf(stderr, L"%ls\n", err.c_str());
        return 2;
    }
    std::vector<BYTE> img;
    PeInfo info;
    if (!build_pe_image(file, img, info, err)) {
        fwprintf(stderr, L"PE invalido: %ls\n", err.c_str());
        return 3;
    }

    // 2. Mapeia manualmente no alvo (relocs, imports, headers zerados).
    RemoteMapResult map;
    int status = map_image_remote(pid, info, std::move(img), map, err);
    if (status != 0) {
        fwprintf(stderr, L"manual map falhou (%d): %ls\n", status, err.c_str());
        return status;
    }

    // 3. Executa o entrypoint no alvo sem LoadLibrary.
    int attempts = 0;
    DWORD flag = 0;
    DWORD usedTid = 0;
    if (tidArg) {
        usedTid = tidArg;
        status = hijack_and_wait(pid, tidArg, map.stub, nullptr, map.flagAddr,
                                 12, attempts, flag, err);
    } else {
        status = hijack_via_remote_thread(pid, map.stub, map.flagAddr,
                                          attempts, flag, usedTid, err);
        // Se nem chegou a criar a thread remota, tenta sequestrar thread existente.
        if (status != 0 && status != 16 && status != 17) {
            DWORD tid = pick_worker_thread(pid);
            if (tid) {
                int a2 = 0;
                DWORD f2 = 0;
                std::wstring e2;
                int st2 = hijack_and_wait(pid, tid, map.stub, nullptr, map.flagAddr,
                                          12, a2, f2, e2);
                attempts += a2;
                if (st2 == 0) {
                    status = 0;
                    flag = f2;
                    usedTid = tid;
                    err.clear();
                }
            }
        }
    }

    if (status == 0) {
        DWORD ret = flag ? (flag & 1u) : 0;
        wprintf(L"map base=%p entry=0x%llX stub=%p thread=%lu attempts=%d flag=0x%lX DllMain_ret=%lu\n",
                map.base, (unsigned long long)map.entry, map.stub,
                usedTid, attempts, flag, ret);
        return ret ? 0 : 17;
    }
    fwprintf(stderr, L"hijack falhou (%d): %ls\n", status, err.c_str());
    return status ? status : 16;
}
