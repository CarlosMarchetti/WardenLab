#include "injector/classic.h"
#include "injector/cli.h"

int wmain(int argc, wchar_t** argv) {
    InjectArgs a = parse_classic_args(argc, argv);
    if (!a.ok) {
        print_classic_usage();
        return 1;
    }
    return inject_classic(a.pid, a.dllPath, a.holdMs);
}
