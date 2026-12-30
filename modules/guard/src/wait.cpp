#include "guard/wait.h"

bool sleep_interruptible(const StopFlag& stop, DWORD totalMs) {
    DWORD waited = 0;
    while (waited < totalMs) {
        if (stop.requested()) return false;
        DWORD rem = totalMs - waited;
        DWORD step = rem < 100 ? rem : 100;
        Sleep(step);
        waited += step;
    }
    return !stop.requested();
}
