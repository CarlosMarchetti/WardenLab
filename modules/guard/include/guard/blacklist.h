#pragma once
#include <string>
#include <vector>

// Listas de processos, DLLs, janelas e drivers de traca conhecidos; nomes em minusculas.
const std::vector<std::wstring>& bl_processes();
const std::vector<std::wstring>& bl_dlls();
const std::vector<std::wstring>& bl_window_titles();
const std::vector<std::wstring>& bl_kernel_substrings();
