#pragma once
#include <windows.h>

// Operacoes comuns aos dois injectors.

// Abre o processo alvo com PROCESS_ALL_ACCESS. Retorna nullptr e define lastError.
HANDLE open_target_process(DWORD pid, DWORD& lastError);

// Aloca `bytes` no alvo e copia `data`. Em falha retorna nullptr; stage=1
// (VirtualAllocEx) ou 2 (WriteProcessMemory) e lastError dizem o motivo.
LPVOID copy_to_target(HANDLE h, const void* data, SIZE_T bytes, DWORD protect,
                      int& stage, DWORD& lastError);

// Thread start address de uma exportacao de kernel32 (mesma base nos processos x64).
LPTHREAD_START_ROUTINE kernel32_thread_start(const char* exportName);
