#pragma once
#include <windows.h>
#include <atomic>

class StopFlag {
public:
    void request() { flag_.store(true, std::memory_order_relaxed); }
    bool requested() const { return flag_.load(std::memory_order_relaxed); }

private:
    std::atomic<bool> flag_{false};
};

bool sleep_interruptible(const StopFlag& stop, DWORD totalMs);
