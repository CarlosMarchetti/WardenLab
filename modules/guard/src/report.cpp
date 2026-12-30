#include "guard/report.h"
#include "guard/strings.h"

std::wstring format_event(const wchar_t* watcher, const wchar_t* code, const std::wstring& detail, DWORD pid) {
    std::wstring w = L"[";
    w += watcher;
    w += L"] ";
    w += code;
    if (pid) {
        w += L" (pid ";
        w += std::to_wstring(pid);
        w += L")";
    }
    w += L": ";
    w += detail;
    return w;
}

Reporter::~Reporter() {
    close();
}

void Reporter::open(const std::wstring& path) {
    std::lock_guard<std::mutex> lk(log_mtx_);
    if (file_) {
        fclose(file_);
        file_ = nullptr;
    }
    if (!path.empty()) file_ = _wfopen(path.c_str(), L"ab");
}

void Reporter::close() {
    std::lock_guard<std::mutex> lk(log_mtx_);
    if (file_) {
        fclose(file_);
        file_ = nullptr;
    }
}

void Reporter::line(const std::wstring& line) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char ts[32];
    snprintf(ts, sizeof(ts), "%02d:%02d:%02d.%03d", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    std::string s = "[" + std::string(ts) + "] " + to_utf8(line) + "\n";
    std::lock_guard<std::mutex> lk(log_mtx_);
    fputs(s.c_str(), stdout);
    fflush(stdout);
    if (file_) {
        fputs(s.c_str(), file_);
        fflush(file_);
    }
}

void Reporter::event(const wchar_t* watcher, const wchar_t* code, const std::wstring& detail, DWORD pid) {
    line(format_event(watcher, code, detail, pid));
}

bool Reporter::seen_once(const std::wstring& key) {
    std::lock_guard<std::mutex> lk(seen_mtx_);
    if (seen_.count(key)) return false;
    seen_.insert(key);
    return true;
}

Reporter& reporter() {
    static Reporter instance;
    return instance;
}
