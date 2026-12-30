#pragma once
#include <windows.h>

// Injecao de shellcode remoto (sem DLL): aloca pagina RWX no alvo com
// "jmp $" (0xEB 0xFE) e cria thread remota apontando para ela. O start address
// fica em memoria privada, fora de qualquer modulo -> THREAD_INJETADA_CODIGO_A_MAO.
int inject_shellcode(DWORD pid, DWORD holdMs);
