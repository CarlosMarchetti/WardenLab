#include "guard/watcher.h"
#include "guard/report.h"
#include <string>
#include <vector>

namespace {

const wchar_t* action_name(DWORD a) {
    switch (a) {
        case FILE_ACTION_ADDED: return L"criado";
        case FILE_ACTION_REMOVED: return L"apagado";
        case FILE_ACTION_MODIFIED: return L"modificado";
        case FILE_ACTION_RENAMED_OLD_NAME: return L"renomeado(de)";
        case FILE_ACTION_RENAMED_NEW_NAME: return L"renomeado(para)";
        default: return L"?";
    }
}

} // namespace

void run_folder_watcher(const GuardOptions& opt, StopFlag& stop) {
    if (opt.folder.empty()) return;
    HANDLE dir = CreateFileW(opt.folder.c_str(), FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
    if (dir == INVALID_HANDLE_VALUE) {
        reporter().event(L"folder", L"PASTA_NAO_ABRIU",
                         L"a vigia de pastas nao abriu a pasta: " + opt.folder);
        return;
    }
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    OVERLAPPED ov{};
    ov.hEvent = ev;
    std::vector<BYTE> buf(64 * 1024);

    while (!stop.requested()) {
        DWORD ret = 0;
        ResetEvent(ev);
        BOOL ok = ReadDirectoryChangesW(dir, buf.data(), (DWORD)buf.size(), TRUE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
            FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_CREATION,
            nullptr, &ov, nullptr);
        if (!ok) {
            reporter().event(L"folder", L"VIGIA_PASTA_PAROU",
                             L"ReadDirectoryChangesW falhou, erro " + std::to_wstring(GetLastError()));
            break;
        }
        DWORD wr = WaitForSingleObject(ev, 500);
        if (wr == WAIT_TIMEOUT) {
            CancelIoEx(dir, &ov);
            GetOverlappedResult(dir, &ov, &ret, TRUE);
            continue;
        }
        if (!GetOverlappedResult(dir, &ov, &ret, FALSE)) break;

        BYTE* p = buf.data();
        for (;;) {
            auto* fni = reinterpret_cast<FILE_NOTIFY_INFORMATION*>(p);
            std::wstring name(fni->FileName, fni->FileNameLength / 2);
            if (reporter().seen_once(L"folder|" + name + L"|" + std::to_wstring(fni->Action))) {
                reporter().event(L"folder", L"ARQUIVO_MUDOU",
                                 name + L" " + action_name(fni->Action));
            }
            if (fni->NextEntryOffset == 0) break;
            p += fni->NextEntryOffset;
        }
    }
    CloseHandle(ev);
    CloseHandle(dir);
}
