#pragma once
#include <windows.h>
#include <string>

DWORD pick_worker_thread(DWORD pid);

// Sequestra uma thread existente: SuspendThread + SetThreadContext (Rip=stub)
// + ResumeThread. A thread nao nasce em codigo novo; Win32StartAddress continua
// no modulo original. paramBlock vai em RCX, mas o stub ignora (embutido).
// Retorno: 0 ok; 13 OpenThread; 14 OpenProcess(read); 16 flag ausente; 17 encerrou.
int hijack_and_wait(DWORD pid, DWORD tid, void* stub, void* paramBlock,
                    ULONGLONG flagAddr, int maxAttempts, int& attemptsOut,
                    DWORD& flagOut, std::wstring& err);

// Cria thread remota suspensa com Win32StartAddress nominal em
// kernel32!LoadLibraryW (fica em modulo) e troca o RIP para o stub antes de
// retomar; o handle de escrita e fechado antes do ResumeThread.
// Retorno: 0 ok; 4 OpenProcess; 7 CreateRemoteThread; 8 OpenProcess(read);
// 13 OpenThread/contexto; 16 flag ausente; 17 encerrou.
int hijack_via_remote_thread(DWORD pid, void* stub, ULONGLONG flagAddr,
                             int& attemptsOut, DWORD& flagOut, DWORD& tidOut,
                             std::wstring& err);
