// Testes unitarios do nucleo do guard (strings, blacklist, report, target, wait, config).
#include "guard/blacklist.h"
#include "guard/config.h"
#include "guard/report.h"
#include "guard/strings.h"
#include "guard/target.h"
#include "guard/wait.h"
#include <cstdio>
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

static void test_strings() {
    CHECK(to_utf8(L"abc") == "abc");
    CHECK(to_utf8(L"") == "");
    CHECK(to_utf8(L"caf\u00E9") == "caf\xC3\xA9");
    CHECK(lower_wide(L"AbC-123") == L"abc-123");
    CHECK(starts_with_ci(L"C:\\Windows\\System32", L"c:\\windows\\"));
    CHECK(!starts_with_ci(L"C:\\Windows", L"D:\\"));
    CHECK(!starts_with_ci(L"ab", L"abc"));
    CHECK(starts_with_ci(L"abc", L""));
    CHECK(hex_ptr(0x1234) == L"0x1234");
    CHECK(hex_ptr(0) == L"0x0");
}

static void test_report() {
    CHECK(format_event(L"proc", L"PROGRAMA_PROIBIDO", L"detalhe", 42) ==
          L"[proc] PROGRAMA_PROIBIDO (pid 42): detalhe");
    CHECK(format_event(L"wine", L"WINE_DETECTADO", L"x", 0) ==
          L"[wine] WINE_DETECTADO: x");
    CHECK(reporter().seen_once(L"unit|chave-a"));
    CHECK(!reporter().seen_once(L"unit|chave-a"));
    CHECK(reporter().seen_once(L"unit|chave-b"));
}

static bool has(const std::vector<std::wstring>& v, const wchar_t* s) {
    for (const auto& x : v) {
        if (x == s) return true;
    }
    return false;
}

static void test_blacklist() {
    CHECK(has(bl_processes(), L"cheatengine.exe"));
    CHECK(has(bl_processes(), L"injector.exe"));
    CHECK(has(bl_processes(), L"frida.exe"));
    CHECK(has(bl_processes(), L"pulover's macro creator.exe"));
    CHECK(!has(bl_processes(), L"javaw.exe"));
    CHECK(!has(bl_processes(), L"lab_map.exe"));
    CHECK(has(bl_dlls(), L"vape.dll"));
    CHECK(has(bl_dlls(), L"frida-agent.dll"));
    CHECK(has(bl_dlls(), L"dbk64.sys"));
    CHECK(!has(bl_dlls(), L"test_dll.dll"));
    CHECK(has(bl_window_titles(), L"cheat engine"));
    CHECK(has(bl_window_titles(), L"ida pro"));
    CHECK(has(bl_kernel_substrings(), L"dbk64"));
    CHECK(has(bl_kernel_substrings(), L"windivert"));
    CHECK(bl_processes().size() > 120);
    CHECK(bl_dlls().size() > 30);
}

static void test_wait() {
    StopFlag stop;
    CHECK(sleep_interruptible(stop, 0));
    CHECK(sleep_interruptible(stop, 20));
    stop.request();
    CHECK(!sleep_interruptible(stop, 5000));
}

static void test_config() {
    {
        wchar_t a0[] = L"guard_sim.exe";
        wchar_t* argv[] = { a0 };
        GuardOptions o;
        ParseResult r = parse_guard_options(1, argv, o);
        CHECK(r.ok);
        CHECK(!r.help);
        CHECK(o.targetPid == 0);
        CHECK(o.targetExe.empty());
        CHECK(o.folder.empty());
        CHECK(o.intervalMs == 1000);
        CHECK(o.enableProc && o.enableModule && o.enableThread && o.enableHandle);
        CHECK(o.enableInput && o.enableFolder);
        CHECK(!o.once);
        CHECK(o.logPath.empty());
    }
    {
        wchar_t a0[] = L"guard_sim.exe";
        wchar_t a1[] = L"--target";
        wchar_t a2[] = L"4321";
        wchar_t a3[] = L"--interval";
        wchar_t a4[] = L"250";
        wchar_t a5[] = L"--log";
        wchar_t a6[] = L"guard.log";
        wchar_t a7[] = L"--exe";
        wchar_t a8[] = L"javaw.exe";
        wchar_t a9[] = L"--folder";
        wchar_t a10[] = L"C:\\temp";
        wchar_t a11[] = L"--once";
        wchar_t* argv[] = { a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11 };
        GuardOptions o;
        ParseResult r = parse_guard_options(12, argv, o);
        CHECK(r.ok);
        CHECK(o.targetPid == 4321);
        CHECK(o.intervalMs == 250);
        CHECK(o.logPath == L"guard.log");
        CHECK(o.targetExe == L"javaw.exe");
        CHECK(o.folder == L"C:\\temp");
        CHECK(o.once);
    }
    {
        wchar_t a0[] = L"guard_sim.exe";
        wchar_t a1[] = L"--no-input";
        wchar_t a2[] = L"--no-handle";
        wchar_t a3[] = L"--no-proc";
        wchar_t a4[] = L"--no-module";
        wchar_t a5[] = L"--no-thread";
        wchar_t a6[] = L"--no-folder";
        wchar_t* argv[] = { a0, a1, a2, a3, a4, a5, a6 };
        GuardOptions o;
        ParseResult r = parse_guard_options(7, argv, o);
        CHECK(r.ok);
        CHECK(!o.enableInput && !o.enableHandle && !o.enableProc);
        CHECK(!o.enableModule && !o.enableThread && !o.enableFolder);
    }
    {
        wchar_t a0[] = L"guard_sim.exe";
        wchar_t a1[] = L"--target";
        wchar_t* argv[] = { a0, a1 };
        GuardOptions o;
        ParseResult r = parse_guard_options(2, argv, o);
        CHECK(!r.ok);
        CHECK(r.exitCode == 1);
        CHECK(r.error.find(L"--target") != std::wstring::npos);
    }
    {
        wchar_t a0[] = L"guard_sim.exe";
        wchar_t a1[] = L"--interval";
        wchar_t a2[] = L"--once";
        wchar_t* argv[] = { a0, a1, a2 };
        GuardOptions o;
        ParseResult r = parse_guard_options(3, argv, o);
        // "--once" vira valor de --interval (_wtoi = 0); normalizado no main.
        CHECK(r.ok);
        CHECK(o.intervalMs == 0);
        CHECK(!o.once);
    }
    {
        wchar_t a0[] = L"guard_sim.exe";
        wchar_t a1[] = L"--help";
        wchar_t* argv[] = { a0, a1 };
        GuardOptions o;
        ParseResult r = parse_guard_options(2, argv, o);
        CHECK(r.ok);
        CHECK(r.help);
        CHECK(r.exitCode == 0);
    }
    {
        wchar_t a0[] = L"guard_sim.exe";
        wchar_t a1[] = L"--inexistente";
        wchar_t* argv[] = { a0, a1 };
        GuardOptions o;
        ParseResult r = parse_guard_options(2, argv, o);
        CHECK(!r.ok);
        CHECK(r.exitCode == 1);
        CHECK(r.error.find(L"desconhecida") != std::wstring::npos);
    }
}

static void test_target() {
    const DWORD self = GetCurrentProcessId();
    CHECK(find_pid_by_exe(L"__warden_processo_inexistente__.exe") == 0);
    CHECK(find_pid_by_exe(L"TEST_GUARD_CORE.EXE") != 0);
    auto mods = enum_modules_toolhelp(self);
    CHECK(!mods.empty());
    bool foundSelf = false;
    for (const auto& m : mods) {
        CHECK(m.base != nullptr);
        CHECK(m.size > 0);
        CHECK(!m.path.empty());
        if (lower_wide(m.name) == L"test_guard_core.exe") foundSelf = true;
    }
    CHECK(foundSelf);
    CHECK(enum_modules_toolhelp(0xFFFFFFF0u).empty());
}

int main() {
    test_strings();
    test_report();
    test_blacklist();
    test_wait();
    test_config();
    test_target();
    std::printf("test_guard_core: %d checks, %d falhas\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
