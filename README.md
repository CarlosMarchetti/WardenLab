# WardenLab

Laboratório modular para Windows x64 com três frentes independentes:

- **guard_sim.exe** — simulador de anti-cheat com watchers de processos, janelas, módulos, threads, handles, input, pasta e Wine.
- **injector.exe / sc_injector.exe / lab_map.exe** — três caminhos de injeção: `CreateRemoteThread(LoadLibraryW)`, thread remota em página RWX e manual mapping com hijack de thread.
- **test_dll.dll + warden.TargetDummy** — cliente JNI sem CRT que localiza a JVM do processo alvo, chama `receiveDllMessage` e recebe ACK; alvo Java de laboratório no lugar do `javaw.exe` do jogo.

Nada aqui se conecta a serviços externos. O alvo Java é um dummy local e as listas do `guard_sim` são genéricas de ferramentas de traça/memória conhecidas.

## Estrutura

```
WardenLab/
  build.ps1                  build unico (g++ MSYS2 UCRT64 + javac JDK 8)
  bin/                       artefatos gerados (fora do Git)
  modules/
    guard/                   guard_sim.exe
      include/guard/         blacklist, config, module_internal, report,
                             strings, target, wait, watcher
      src/                   main, config, report, strings, target, blacklist, wait
      src/watchers/          proc, module_pass, module_signature, module_scan,
                             thread, handle, input, folder, wine
    lab_map/                 lab_map.exe
      include/lab_map/       pe_image, relocator, imports, stub, remote_map, hijack
      src/                   um .cpp por cabecalho + main.cpp
    injector/                injector.exe e sc_injector.exe
      include/injector/      cli, classic, remote_process, shellcode
      src/                   remote_process, classic, shellcode, cli, *_main
    test_dll/                test_dll.dll (sem CRT, importa so KERNEL32.dll)
      include/warden/ipc.h   constantes do contrato de IPC
      src/dll_main.cpp       DllMain: JVM, classe, chamada, log
    target_java/warden/      TargetDummy.java (javac -source 1.8 -target 1.8)
  tests/
    unit/                    2 suites unitarias
    run_all.ps1              build + unitarios + integracao real
```

## Requisitos

- Windows x64, PowerShell 5.1
- `g++` (MSYS2 UCRT64, testado com 16.2) no `PATH`
- JDK 8 em `C:\Program Files\Java\jdk1.8.0_202` ou variável `WARDEN_JDK8`

## Build

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Module guard
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Module all -Clean
```

`-Module` aceita `all`, `guard`, `lab_map`, `injector`, `test_dll`, `target_java`, `tests`. Flags comuns: `-std=c++20 -O2 -Wall -Wextra -DUNICODE -D_UNICODE -finput-charset=UTF-8`; `-municode` nos executáveis com `wmain`.

| Artefato em `bin\` | Origem | Papel |
|---|---|---|
| `guard_sim.exe` | guard | simulador de anti-cheat |
| `lab_map.exe` | lab_map | manual mapping + hijack de thread |
| `injector.exe` | injector | injeção clássica via `LoadLibraryW` |
| `sc_injector.exe` | injector | thread remota em página privada RWX (`EB FE`) |
| `test_dll.dll` | test_dll | cliente JNI sem CRT |
| `java\warden\TargetDummy*.class` | target_java | alvo Java |
| `tests\test_*.exe` | tests | testes unitários |

## Uso

### Alvo Java

```powershell
& 'C:\Program Files\Java\jdk1.8.0_202\bin\javaw.exe' -cp .\bin\java warden.TargetDummy --delay-ms 800
```

O alvo imprime `WARDEN_TARGET pid=<pid> jvm=<versao> ipc=1`, depois `WARDEN_WORKER_PRE`, espera `--delay-ms` e cria a daemon thread `warden-ipc-worker` (loop de `Thread.sleep(50)`), imprimindo `WARDEN_WORKER_POST`. A TID da worker é a única thread nova entre os dois snapshots:

```powershell
$pre  = (Get-Process -Id $pid).Threads | ForEach-Object Id
# espera WARDEN_WORKER_POST no stdout
$post = (Get-Process -Id $pid).Threads | ForEach-Object Id
$workerTid = $post | Where-Object { $pre -notcontains $_ }
```

### guard_sim.exe

```powershell
.\bin\guard_sim.exe --target <pid> --interval 400 --no-input --no-folder --log guard.log
```

Opções: `--target <pid>`, `--exe <nome.exe>`, `--folder <pasta>`, `--interval <ms>` (mínimo 100), `--log <arquivo>`, `--once`, `--no-input`, `--no-handle`, `--no-proc`, `--no-module`, `--no-thread`, `--no-folder`, `--handle-exclude <nome.exe>` (repetível; padrão `cmd.exe`, `conhost.exe`, `explorer.exe`), `--help`/`-h`. Opção sem valor ou desconhecida sai com 1; `--once` não liga `input` nem `folder`.

Formato do log: `[HH:MM:SS.mmm] [watcher] CODIGO (pid N): detalhe` (sem `(pid N)` quando pid = 0). Eventos deduplicados por chave.

| Watcher | Códigos |
|---|---|
| `proc` | `PROGRAMA_PROIBIDO`, `JANELA_PROIBIDA` |
| `wine` | `WINE_DETECTADO` |
| `module` | `DLL_DE_TRAPACA`, `DLL_SEM_ASSINATURA`, `DLL_DE_EDITOR_DESCONHECIDO`, `DLL_ESCONDIDA_DA_LISTA`, `DLL_CARREGADA_A_MAO`, `PROCESSO_INACESSIVEL` |
| `thread` | `THREAD_INJETADA_DLL_ESCONDIDA`, `THREAD_INJETADA_CODIGO_A_MAO`, `SEM_API` |
| `handle` | `PROGRAMA_COM_ACESSO_DE_ESCRITA`, `PROGRAMA_NAO_LEGIVEL_ACESSO_ESCRITA`, `PROCESSO_INACESSIVEL`, `SEM_API` |
| `input` | `ENTRADA_INJETADA`, `SEM_HOOK` |
| `folder` | `ARQUIVO_MUDOU`, `PASTA_NAO_ABRIU`, `VIGIA_PASTA_PAROU` |

Detalhes de implementação:

- **Assinatura**: `WinVerifyTrust` (`WTD_CACHE_ONLY_URL_RETRIEVAL`) + nome do signatário; allowlist `microsoft`, `oracle`, `adoptium`, `eclipse`, `java`, `temurin`. Módulos em `C:\Windows` e o executável principal do alvo são ignorados.
- **Varredura de memória**: `MEM_IMAGE` fora da lista de módulos gera `DLL_ESCONDIDA_DA_LISTA`; `MEM_PRIVATE` com MZ/PE gera `DLL_CARREGADA_A_MAO`.
- **Threads**: `NtQueryInformationThread(ThreadQuerySetWin32StartAddress = 9)`; start address fora de módulos em `MEM_IMAGE` gera `THREAD_INJETADA_DLL_ESCONDIDA`, em memória privada gera `THREAD_INJETADA_CODIGO_A_MAO`.
- **Handles**: `NtQuerySystemInformation(SystemExtendedHandleInformation = 64)`; casa pelo ponteiro do objeto de processo obtido de um handle próprio e confirma com `DuplicateHandle` + `GetProcessId`. Exige `GrantedAccess & (0x20 | 0x08)` (`PROCESS_VM_WRITE | PROCESS_VM_OPERATION`); ignora processos de outra sessão, ruído do sistema e `--handle-exclude`. Piso de 500 ms entre voltas.
- **Input**: hooks `WH_MOUSE_LL`/`WH_KEYBOARD_LL`; flags `LLMHF_INJECTED`/`LLKHF_INJECTED` contam quando o alvo está em foco.

### injector.exe e sc_injector.exe

```powershell
.\bin\injector.exe <pid> .\bin\test_dll.dll --hold-ms 3000
.\bin\sc_injector.exe <pid> --hold-ms 2000
```

`injector.exe` abre o alvo com `PROCESS_ALL_ACCESS`, copia o caminho da DLL com `VirtualAllocEx`/`WriteProcessMemory` e cria thread remota em `kernel32!LoadLibraryW`. `--hold-ms N` mantém os handles abertos por N ms para o watcher de handles amostrar. Exit codes: 2 `OpenProcess`, 3 `VirtualAllocEx`, 4 `WriteProcessMemory`, 5 `GetProcAddress`, 6 `CreateRemoteThread`.

`sc_injector.exe` grava `EB FE` (`jmp $`) em página RWX privada e cria thread remota; imprime `thread remota criada, start=0x... (memoria privada RWX)`.

### lab_map.exe

```powershell
.\bin\lab_map.exe <pid> .\bin\test_dll.dll [--tid <workerTid>]
.\bin\lab_map.exe --pid <pid> --tid <tid> <dll>
```

Pipeline:

1. Lê a DLL do disco e valida PE64; monta `img` com seções nos RVAs.
2. `OpenProcess(VM_OPERATION | VM_WRITE | QUERY_INFORMATION)`, `VirtualAllocEx` (tenta a base preferida, depois qualquer endereço, `PAGE_EXECUTE_READWRITE`), relocações DIR64 (`apply_relocations`; exige `.reloc` se delta ≠ 0), imports por nome/ordinal (`LoadLibraryA` + `GetProcAddress`), zera headers PE (`SizeOfHeaders`), escreve imagem e stub (`kStubSize = 0x1000`), fecha o handle de escrita **antes** de qualquer operação de thread.
3. Executa o entrypoint:
   - `--tid <tid>`: `SuspendThread` + `SetThreadContext` (`Rip = stub`) + `ResumeThread`, até 12 tentativas com polling de ~500 ms do flag.
   - sem `--tid`: `OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION)`, thread remota suspensa com `Win32StartAddress` nominal em `kernel32!LoadLibraryW`, `Rip = stub` via `SetThreadContext`, fecha handle e retoma; polling de ~5 s. Se a criação da thread falhar, cai para hijack de thread existente (`pick_worker_thread`).

Stub x64 (62 bytes): alinha `rsp`, chama `entry(base, 1, nullptr)` com os argumentos embutidos no código, grava `0x80000000 | retorno` em `stub + 0x800` (`kStubFlagOffset`) e termina em `jmp $`.

Saída de sucesso: `map base=%p entry=0x%llX stub=%p thread=%lu attempts=%d flag=0x%lX DllMain_ret=%lu`.

| Exit | Significado |
|---|---|
| 0 | entrypoint executou e retornou TRUE |
| 1 | uso incorreto |
| 2 | leitura do arquivo da DLL |
| 3 | PE inválido |
| 4 | `OpenProcess` |
| 5 | `VirtualAllocEx` da imagem |
| 6 | relocs ausentes/erro |
| 7 | `LoadLibraryA` de dependência |
| 8 | import não resolvido/fora da imagem |
| 9 | `WriteProcessMemory` da imagem |
| 10 | `VirtualAllocEx` do stub |
| 11 | `WriteProcessMemory` do stub |
| 12 | nenhuma thread do alvo |
| 13 | `OpenThread`/contexto |
| 14 | `OpenProcess` de leitura do flag |
| 16 | flag nunca apareceu |
| 17 | entrypoint retornou FALSE / alvo encerrou |

Limites: cobre relocações DIR64 e imports por nome/ordinal; não trata TLS, delay-imports, SEH nem assinatura. O stub sacrifica a thread hijackada (`jmp $`); o alvo permanece vivo pela thread principal.

### test_dll.dll e contrato de IPC

O `test_dll.dll` é compilado com `-shared -nostdlib -fno-exceptions -fno-rtti -Wl,-e,DllMain -Wl,--exclude-all-symbols` (importa apenas `KERNEL32.dll`, sem exports). `DllMain` só age em `DLL_PROCESS_ATTACH` e sempre retorna TRUE.

Fluxo:

1. `loader = 1` se `GetModuleHandleExW(FROM_ADDRESS | UNCHANGED_REFCOUNT, &DllMain)` encontra o módulo (carga clássica); caso contrário `loader = 2` (manual map).
2. `GetModuleHandleW(L"jvm.dll")` → `JNI_GetCreatedJavaVMs` → `GetEnv(JNI_VERSION_1_6)`; se `JNI_EDETACHED`, `AttachCurrentThread` (e `DetachCurrentThread` no fim).
3. Resolve `warden/TargetDummy` via `FindClass` (`lookup=findclass`); se falhar, limpa a exceção e tenta `Thread.currentThread().getContextClassLoader().loadClass("warden.TargetDummy")` (`lookup=context_loader`), com fallback para `ClassLoader.getSystemClassLoader()`.
4. Chama `receiveDllMessage(int seq, int pid, int tid, int loader, long base, long tick, String note)` e grava o log em `%TEMP%\warden_dll_<pid>.log` (`CREATE_ALWAYS`, uma linha).

Constantes (`include/warden/ipc.h`, espelhadas em `TargetDummy.IPC_VERSION`):

| Constante | Valor |
|---|---|
| `kProtocolVersion` | 1 |
| `kLoaderClassic` / `kLoaderManualMap` | 1 / 2 |
| `kTargetClassSlash` | `warden/TargetDummy` |
| `kTargetClassDotted` | `warden.TargetDummy` |
| `kTargetMethod` | `receiveDllMessage` |
| `kTargetSignature` | `(IIIIJJLjava/lang/String;)Ljava/lang/String;` |
| `kDllNote` | `warden/test_dll v1` |
| `kLogPrefix` / `kLogSuffix` | `warden_dll_` / `.log` |

O alvo valida `seq > 0` e `loader ∈ {1, 2}`; inválido imprime `WARDEN_RECUSOU seq=<seq> loader=<loader> motivo=protocolo_invalido` e devolve `NACK ...`. Válido imprime:

```
WARDEN_RECEBEU seq=1 pid=<pid> tid=<tid> loader=<1|2> base=0x<hex> tick=<n> thread=<nome> note=warden/test_dll v1
```

e devolve `ACK warden v1 seq=1 pid=<pid> tid=<tid> loader=<1|2> base=0x<hex>`. Na carga clássica a thread chama-se `Thread-0`; no manual map, `warden-ipc-worker`.

Log do cliente (uma linha):

```
proto=1 pid=<pid> tid=<tid> hmod=0x<hex> loader=<1|2> reason=<DWORD> stage=<estagio> lookup=<none|findclass|context_loader> jvm=0x<hex> getvms=0x<hex> getenv=<jint> attached=<0|1> cls=0x<hex> mid=0x<hex>[ ack=<ACK ...>]
```

`ack=` só aparece quando o alvo devolveu String não nula.

| `stage` | Significado |
|---|---|
| `no_jvm` | `jvm.dll` não carregada |
| `no_getvms` | `JNI_GetCreatedJavaVMs` ausente |
| `no_vm` | nenhuma JVM criada |
| `getenv_fail` | `GetEnv` recusou JNI 1.6 |
| `attach_fail` | `AttachCurrentThread` falhou |
| `no_class` | `warden.TargetDummy` não encontrada |
| `no_method` | método/assinatura ausente |
| `call_exception` | exceção Java durante a chamada |
| `ack_null` | método devolveu null |
| `ack_chars_fail` | `GetStringUTFChars` retornou nulo |
| `ack` | chamada concluída; `ack=` preenchido |

Marcadores de stdout do alvo (todos com `flush` imediato): `WARDEN_TARGET pid=<pid> jvm=<versao> ipc=1`, `WARDEN_WORKER_PRE`, `WARDEN_WORKER_POST`, `WARDEN_RECEBEU ...`, `WARDEN_RECUSOU ...`.

## Testes

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\run_all.ps1
# opcoes: -SkipBuild | -UnitOnly
```

Fases do `run_all.ps1`:

0. `build.ps1 -Module all` + os 2 binários unitários.
1. Alvo Java real (`javaw.exe`, JDK 8) + `guard_sim --once` = 0 linhas (baseline).
2. Injeção clássica (`injector.exe`): ACK `loader=1`, log com `lookup=findclass`, `tasklist /m` lista a DLL, guard apita `PROGRAMA_PROIBIDO`, `DLL_SEM_ASSINATURA` e `PROGRAMA_COM_ACESSO_DE_ESCRITA`.
3. Manual map (`lab_map.exe --tid <worker>`): ACK `loader=2`, `lookup=context_loader`, guard com 0 linhas, `tasklist /m` sem a DLL, alvo vivo.
4. Shellcode remoto (`sc_injector.exe`): `THREAD_INJETADA_CODIGO_A_MAO` + `PROGRAMA_COM_ACESSO_DE_ESCRITA`.
5. Cliente inválido (`test_dll.dll` em `powershell.exe` sem JVM): log com `stage=no_jvm`, sem `ack=`, processo vivo.

Última execução local (30/12/2026): **42 checks, 0 falhas**; unitários `test_guard_core` 116 checks e `test_lab_map_pe` 64 checks, 0 falhas. Logs em `%TEMP%\kore\warden_it`.

O `test_dll.dll` também foi validado no Minecraft real (LiteLoader 1.5.2, JDK 8): `lab_map.exe` sem `--tid` mapeou a DLL, o alvo registrou `loader=2 stage=no_class lookup=context_loader attached=0` (classe `warden.TargetDummy` só existe no laboratório), `tasklist /m` não listou a DLL e o guard não gerou linhas da DLL nem do injetor.

## Limitações

- O alvo Java é um dummy de laboratório; não há integração com JVMTI nem com anti-cheat real.
- `lab_map` não trata TLS, delay-imports nem SEH; o stub sacrifica a thread hijackada.
- A janela em que o handle de escrita do `lab_map` fica aberto é de poucos milissegundos; um watcher que amostre exatamente essa janela ainda detecta (corrida).
- `run_all.ps1` depende do `javaw.exe` do JDK 8 e de exatamente uma thread nova entre `WARDEN_WORKER_PRE` e `WARDEN_WORKER_POST`.
