#pragma once
#include <windows.h>
#include <cstdio>
#include <mutex>
#include <set>
#include <string>

std::wstring format_event(const wchar_t* watcher, const wchar_t* code, const std::wstring& detail, DWORD pid);

// Log (stdout + arquivo opcional) e deduplicacao por chave.
class Reporter {
public:
    ~Reporter();

    Reporter(const Reporter&) = delete;
    Reporter& operator=(const Reporter&) = delete;

    void open(const std::wstring& path);
    void close();

    void line(const std::wstring& line);
    void event(const wchar_t* watcher, const wchar_t* code, const std::wstring& detail, DWORD pid = 0);
    bool seen_once(const std::wstring& key);

private:
    Reporter() = default;
    friend Reporter& reporter();

    std::FILE* file_ = nullptr;
    std::mutex log_mtx_;
    std::mutex seen_mtx_;
    std::set<std::wstring> seen_;
};

Reporter& reporter();
