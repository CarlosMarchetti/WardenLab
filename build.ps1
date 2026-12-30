param(
    [ValidateSet('all','guard','lab_map','injector','test_dll','target_java','tests')]
    [string]$Module = 'all',
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$bin  = Join-Path $root 'bin'
$jdk  = if ($env:WARDEN_JDK8) { $env:WARDEN_JDK8 } else { 'C:\Program Files\Java\jdk1.8.0_202' }

if ($Clean -and (Test-Path $bin)) { Remove-Item -Recurse -Force $bin }
New-Item -ItemType Directory -Force -Path $bin | Out-Null

$common = @('-std=c++20','-O2','-Wall','-Wextra','-DUNICODE','-D_UNICODE','-finput-charset=UTF-8')
$guardInc   = Join-Path $root 'modules\guard\include'
$labMapInc  = Join-Path $root 'modules\lab_map\include'
$injectInc  = Join-Path $root 'modules\injector\include'
$dllInc     = Join-Path $root 'modules\test_dll\include'

function Want([string]$name) { return ($Module -eq 'all' -or $Module -eq $name) }

function Build-Cpp([string]$label, [string]$out, [string[]]$sources, [string[]]$flags, [string[]]$libs = @()) {
    Write-Host "== $label =="
    $all = @($flags) + @('-o', $out) + @($sources) + @($libs)
    & g++ @all
    if ($LASTEXITCODE -ne 0) { throw "falha ao compilar $label" }
}

# guard
if (Want 'guard') {
    $s = Join-Path $root 'modules\guard\src'
    $src = @(
        'main.cpp','config.cpp','report.cpp','strings.cpp','target.cpp','blacklist.cpp','wait.cpp',
        'watchers\proc.cpp','watchers\module_pass.cpp','watchers\module_signature.cpp','watchers\module_scan.cpp',
        'watchers\thread.cpp','watchers\handle.cpp','watchers\input.cpp','watchers\folder.cpp','watchers\wine.cpp'
    ) | ForEach-Object { Join-Path $s $_ }
    Build-Cpp 'guard_sim.exe' (Join-Path $bin 'guard_sim.exe') $src `
        ($common + @('-municode','-pthread','-I',$guardInc)) `
        @('-lpsapi','-lwintrust','-lcrypt32','-ladvapi32','-luser32','-lntdll','-lole32')
}

# lab_map
if (Want 'lab_map') {
    $base = Join-Path $root 'modules\lab_map'
    $src = @(
        'main.cpp','pe_image.cpp','relocator.cpp','imports.cpp','stub.cpp','remote_map.cpp','hijack.cpp'
    ) | ForEach-Object { Join-Path $base ('src\' + $_) }
    Build-Cpp 'lab_map.exe' (Join-Path $bin 'lab_map.exe') $src `
        ($common + @('-municode','-I',(Join-Path $base 'include')))
}

# injector (classico + shellcode)
if (Want 'injector') {
    $base = Join-Path $root 'modules\injector'
    $src = Join-Path $base 'src'
    $flags = $common + @('-municode','-I',(Join-Path $base 'include'))
    Build-Cpp 'injector.exe' (Join-Path $bin 'injector.exe') @(
        (Join-Path $src 'remote_process.cpp'),
        (Join-Path $src 'classic.cpp'),
        (Join-Path $src 'cli.cpp'),
        (Join-Path $src 'classic_main.cpp')
    ) $flags
    Build-Cpp 'sc_injector.exe' (Join-Path $bin 'sc_injector.exe') @(
        (Join-Path $src 'remote_process.cpp'),
        (Join-Path $src 'shellcode.cpp'),
        (Join-Path $src 'cli.cpp'),
        (Join-Path $src 'shellcode_main.cpp')
    ) $flags
}

# test_dll (sem CRT: importa apenas KERNEL32)
if (Want 'test_dll') {
    if (-not (Test-Path (Join-Path $jdk 'include\jni.h'))) {
        throw "JDK 8 nao encontrado em $jdk (ajuste WARDEN_JDK8)"
    }
    $dllFlags = $common + @(
        '-shared','-nostdlib','-fno-exceptions','-fno-rtti',
        '-I', $dllInc,
        '-I', (Join-Path $jdk 'include'),
        '-I', (Join-Path $jdk 'include\win32'),
        '-Wl,-e,DllMain','-Wl,--exclude-all-symbols'
    )
    Build-Cpp 'test_dll.dll' (Join-Path $bin 'test_dll.dll') @(
        (Join-Path $root 'modules\test_dll\src\dll_main.cpp')
    ) $dllFlags @('-lkernel32')
}

# target_java
if (Want 'target_java') {
    if (-not (Test-Path (Join-Path $jdk 'bin\javac.exe'))) {
        throw "JDK 8 nao encontrado em $jdk (ajuste WARDEN_JDK8)"
    }
    Write-Host '== target_java (TargetDummy.class) =='
    $javaOut = Join-Path $bin 'java'
    New-Item -ItemType Directory -Force -Path $javaOut | Out-Null
    & (Join-Path $jdk 'bin\javac.exe') -encoding UTF-8 -source 1.8 -target 1.8 -d $javaOut `
        (Join-Path $root 'modules\target_java\warden\TargetDummy.java')
    if ($LASTEXITCODE -ne 0) { throw 'falha ao compilar TargetDummy.java' }
}

# testes unitarios
if (Want 'tests') {
    $testsBin = Join-Path $bin 'tests'
    New-Item -ItemType Directory -Force -Path $testsBin | Out-Null
    $guardSrc = Join-Path $root 'modules\guard\src'
    $labSrc   = Join-Path $root 'modules\lab_map\src'

    Build-Cpp 'test_guard_core.exe' (Join-Path $testsBin 'test_guard_core.exe') @(
        (Join-Path $root 'tests\unit\test_guard_core.cpp'),
        (Join-Path $guardSrc 'strings.cpp'),
        (Join-Path $guardSrc 'blacklist.cpp'),
        (Join-Path $guardSrc 'report.cpp'),
        (Join-Path $guardSrc 'target.cpp'),
        (Join-Path $guardSrc 'wait.cpp'),
        (Join-Path $guardSrc 'config.cpp')
    ) ($common + @('-pthread','-I', $guardInc))

    Build-Cpp 'test_lab_map_pe.exe' (Join-Path $testsBin 'test_lab_map_pe.exe') @(
        (Join-Path $root 'tests\unit\test_lab_map_pe.cpp'),
        (Join-Path $labSrc 'pe_image.cpp'),
        (Join-Path $labSrc 'relocator.cpp'),
        (Join-Path $labSrc 'stub.cpp')
    ) ($common + @('-I', (Join-Path $root 'modules\lab_map\include')))
}

Write-Host ''
Write-Host 'build OK ->' $bin
Get-ChildItem $bin -Recurse -File | Select-Object FullName, Length | Format-Table -AutoSize
