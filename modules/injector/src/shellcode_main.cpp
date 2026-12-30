#include "injector/cli.h"
#include "injector/shellcode.h"

int wmain(int argc, wchar_t** argv) {
    InjectArgs a = parse_shellcode_args(argc, argv);
    if (!a.ok) {
        print_shellcode_usage();
        return 1;
    }
    return inject_shellcode(a.pid, a.holdMs);
}
