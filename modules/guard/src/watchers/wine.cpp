#include "guard/watcher.h"
#include "guard/report.h"

void run_wine_check(const GuardOptions& opt, StopFlag& stop) {
    (void)opt;
    (void)stop;
    bool wine = false;
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Wine", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        wine = true;
        RegCloseKey(k);
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Wine", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        wine = true;
        RegCloseKey(k);
    }
    const wchar_t* vars[] = { L"WINEPREFIX", L"WINELOADER", L"WINESERVER", L"WINEDLLOVERRIDES" };
    for (auto v : vars) {
        if (GetEnvironmentVariableW(v, nullptr, 0) > 0) wine = true;
    }
    if (wine) {
        reporter().event(L"wine", L"WINE_DETECTADO",
                         L"ambiente Wine detectado (anti-cheat original bloquearia)");
    }
}
