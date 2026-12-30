#pragma once
#include "guard/config.h"
#include "guard/wait.h"

using WatcherFn = void (*)(const GuardOptions&, StopFlag&);

void run_proc_watcher(const GuardOptions& opt, StopFlag& stop);
void run_module_watcher(const GuardOptions& opt, StopFlag& stop);
void run_thread_watcher(const GuardOptions& opt, StopFlag& stop);
void run_handle_watcher(const GuardOptions& opt, StopFlag& stop);
void run_input_watcher(const GuardOptions& opt, StopFlag& stop);
void run_folder_watcher(const GuardOptions& opt, StopFlag& stop);
void run_wine_check(const GuardOptions& opt, StopFlag& stop);
