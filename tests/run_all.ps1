# Testes unitarios + integracao real do WardenLab (ASCII-only, PowerShell 5.1).
# Fases: build/unitarios, baseline, injecao classica, manual map, shellcode, sem JVM.
param(
    [switch]$SkipBuild,
    [switch]$UnitOnly
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'bin'
$jdk = if ($env:WARDEN_JDK8) { $env:WARDEN_JDK8 } else { 'C:\Program Files\Java\jdk1.8.0_202' }
$javaw = Join-Path $jdk 'bin\javaw.exe'
$javaDir = Join-Path $bin 'java'
$dll = Join-Path $bin 'test_dll.dll'
$work = Join-Path (Join-Path $env:TEMP 'kore') 'warden_it'
$tempDir = $env:TEMP

$script:Checks = 0
$script:Fails = 0
$script:FailMsgs = New-Object System.Collections.ArrayList
$script:Targets = New-Object System.Collections.ArrayList
$script:Guards = New-Object System.Collections.ArrayList
$script:PsProc = $null

function Check([bool]$cond, [string]$msg) {
    $script:Checks++
    if ($cond) {
        Write-Host "[PASS] $msg"
    } else {
        $script:Fails++
        [void]$script:FailMsgs.Add($msg)
        Write-Host "[FAIL] $msg" -ForegroundColor Red
    }
}

function Info([string]$msg) {
    Write-Host "       $msg"
}

function Read-TextFile([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    try {
        $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $sr = New-Object IO.StreamReader($fs)
        $txt = $sr.ReadToEnd()
        $sr.Close()
        $fs.Close()
        return $txt
    } catch {
        return ''
    }
}

function Read-Lines([string]$path) {
    $txt = Read-TextFile $path
    if (-not $txt) { return @() }
    return @($txt -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 })
}

function Show-Lines([string]$title, $lines) {
    Write-Host "       $title ($($lines.Count) linha(s)):"
    foreach ($l in $lines) {
        Write-Host "         $l"
    }
}

function Wait-FileMatch([string]$path, [string]$pattern, [int]$timeoutMs) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        $txt = Read-TextFile $path
        if ($txt) {
            $m = [regex]::Match($txt, $pattern)
            if ($m.Success) { return $m }
        }
        Start-Sleep -Milliseconds 50
    }
    return $null
}

function Start-JavaTarget([string]$tag, [int]$delayMs) {
    $out = Join-Path $work "$tag.out.txt"
    $err = Join-Path $work "$tag.err.txt"
    Remove-Item -LiteralPath $out, $err -ErrorAction SilentlyContinue
    $argLine = '-cp "' + $javaDir + '" warden.TargetDummy --delay-ms ' + $delayMs
    $p = Start-Process -FilePath $javaw -ArgumentList $argLine -WorkingDirectory $bin `
        -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -WindowStyle Hidden
    [void]$script:Targets.Add($p)

    $marker = Wait-FileMatch $out 'WARDEN_TARGET pid=(\d+)' 15000
    if (-not $marker) {
        throw "target $tag nao imprimiu WARDEN_TARGET (stderr: $(Read-TextFile $err))"
    }
    $pid2 = [int]$marker.Groups[1].Value

    $pre = Wait-FileMatch $out 'WARDEN_WORKER_PRE' 5000
    if (-not $pre) { throw "target $tag nao imprimiu WARDEN_WORKER_PRE" }
    $before = @()
    try {
        $before = @((Get-Process -Id $pid2 -ErrorAction Stop).Threads | ForEach-Object { [int]$_.Id })
    } catch {
        throw "nao consegui listar threads do target $tag (pid $pid2): $($_.Exception.Message)"
    }
    $post = Wait-FileMatch $out 'WARDEN_WORKER_POST' 10000
    if (-not $post) { throw "target $tag nao imprimiu WARDEN_WORKER_POST" }
    $after = @()
    try {
        $after = @((Get-Process -Id $pid2 -ErrorAction Stop).Threads | ForEach-Object { [int]$_.Id })
    } catch {
        throw "nao consegui listar threads do target $tag apos POST: $($_.Exception.Message)"
    }
    $newTids = @($after | Where-Object { $before -notcontains $_ })

    return [pscustomobject]@{
        Tag = $tag; Proc = $p; Pid = $pid2; Out = $out; Err = $err; NewTids = $newTids
    }
}

function Stop-Target($t) {
    if ($t -and $t.Pid) {
        try { Stop-Process -Id $t.Pid -Force -ErrorAction SilentlyContinue } catch { }
        Start-Sleep -Milliseconds 300
    }
}

function Start-Guard([int]$targetPid, [string]$logPath, [string]$tag, [int]$intervalMs) {
    $out = Join-Path $work "guard_$tag.out.txt"
    $err = Join-Path $work "guard_$tag.err.txt"
    Remove-Item -LiteralPath $logPath, $out, $err -ErrorAction SilentlyContinue
    $argLine = '--target ' + $targetPid + ' --interval ' + $intervalMs +
               ' --no-input --no-folder --log "' + $logPath + '"'
    $p = Start-Process -FilePath (Join-Path $bin 'guard_sim.exe') -ArgumentList $argLine `
        -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -WindowStyle Hidden
    [void]$script:Guards.Add($p)
    Start-Sleep -Milliseconds 500
    return [pscustomobject]@{ Proc = $p; Log = $logPath; Out = $out; Err = $err; Tag = $tag }
}

function Stop-Guard($g) {
    if ($g -and $g.Proc -and -not $g.Proc.HasExited) {
        try { Stop-Process -Id $g.Proc.Id -Force -ErrorAction SilentlyContinue } catch { }
        Start-Sleep -Milliseconds 400
    }
}

function Get-DllLog([int]$targetPid) {
    $path = Join-Path $tempDir ("warden_dll_" + $targetPid + ".log")
    return [pscustomobject]@{ Path = $path; Text = (Read-TextFile $path) }
}

# 0. build + unitarios
New-Item -ItemType Directory -Force -Path $work | Out-Null
Get-ChildItem -Path $tempDir -Filter 'warden_dll_*.log' -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue

if (-not $SkipBuild) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'build.ps1') -Module all |
        Out-Null
    Check ($LASTEXITCODE -eq 0) 'build.ps1 -Module all'
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'RESULTADO: FAIL - build falhou'
        exit 1
    }
}

foreach ($t in 'test_guard_core', 'test_lab_map_pe') {
    $exe = Join-Path $bin "tests\$t.exe"
    $line = (& $exe | Out-String).Trim()
    $code = $LASTEXITCODE
    Info "$line"
    Check ($code -eq 0) "unitario $t"
}

if ($UnitOnly) {
    Write-Host ''
    Write-Host ("RESULTADO: " + $(if ($script:Fails -eq 0) { 'PASS' } else { 'FAIL' }) +
                " - $($script:Checks) checks, $($script:Fails) falhas")
    exit $(if ($script:Fails -eq 0) { 0 } else { 1 })
}

Check (Test-Path -LiteralPath $javaw) "javaw.exe encontrado ($javaw)"
Check (Test-Path -LiteralPath (Join-Path $javaDir 'warden\TargetDummy.class')) 'TargetDummy.class compilado'
if ($script:Fails -gt 0) { exit 1 }

$injector = Join-Path $bin 'injector.exe'
$scInjector = Join-Path $bin 'sc_injector.exe'
$labMap = Join-Path $bin 'lab_map.exe'
$guard = Join-Path $bin 'guard_sim.exe'

try {
    # 1+2. baseline + injecao classica (alvo #1)
    Write-Host ''
    Write-Host '== Fase 1/2: alvo Java #1 - baseline + injecao classica =='
    $t1 = Start-JavaTarget 'classic' 500
    Check ($t1.Proc.Id -eq $t1.Pid) "PID do target confere (processo=$($t1.Proc.Id), marcador=$($t1.Pid))"
    Info ("novas threads entre PRE/POST: " + ($t1.NewTids -join ','))

    $baseLog = Join-Path $work 'baseline.log'
    Remove-Item -LiteralPath $baseLog -ErrorAction SilentlyContinue
    $baseOut = & $guard --target $t1.Pid --once --log $baseLog 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0) 'guard --once exit 0'
    $baseLines = Read-Lines $baseLog
    Check ($baseLines.Count -eq 0) "baseline guard --once = 0 linhas (obtido $($baseLines.Count))"
    if ($baseLines.Count -gt 0) { Show-Lines 'baseline guard' $baseLines }

    $g1 = Start-Guard $t1.Pid (Join-Path $work 'classic_guard.log') 'classic' 400
    $dll1 = Get-DllLog $t1.Pid
    Remove-Item -LiteralPath $dll1.Path -ErrorAction SilentlyContinue
    $injOut = & $injector $t1.Pid $dll --hold-ms 3000 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0) 'injector classico exit 0'
    Check ($injOut -match 'LoadLibraryW remoto: base da DLL = 0x') 'injector classico imprimiu base da DLL'
    $ack1 = Wait-FileMatch $t1.Out 'WARDEN_RECEBEU .*loader=1' 5000
    Check ($null -ne $ack1) 'alvo Java registrou WARDEN_RECEBEU loader=1'
    Start-Sleep -Milliseconds 1000
    Stop-Guard $g1

    $g1Lines = Read-Lines $g1.Log
    Show-Lines 'guard (classico)' $g1Lines
    $g1Text = ($g1Lines -join "`n")
    Check ($g1Text -match '\[proc\] PROGRAMA_PROIBIDO') 'guard classico: PROGRAMA_PROIBIDO (injector.exe)'
    Check ($g1Text -match '\[module\] DLL_SEM_ASSINATURA') 'guard classico: DLL_SEM_ASSINATURA (test_dll.dll)'
    Check ($g1Text -match '\[handle\] PROGRAMA_COM_ACESSO_DE_ESCRITA') 'guard classico: PROGRAMA_COM_ACESSO_DE_ESCRITA'

    $dll1 = Get-DllLog $t1.Pid
    Info ("log da DLL: " + $dll1.Text.Trim())
    Check ($dll1.Text -match 'loader=1') 'log DLL classico: loader=1'
    Check ($dll1.Text -match 'stage=ack') 'log DLL classico: stage=ack'
    Check ($dll1.Text -match 'ack=ACK warden v1 seq=1') 'log DLL classico: ACK do alvo'
    Check ($dll1.Text -match 'lookup=findclass') 'log DLL classico: lookup=findclass'

    $tl1 = (& tasklist /m test_dll.dll /FI "PID eq $($t1.Pid)" 2>&1 | Out-String)
    Check ($tl1 -match 'test_dll\.dll') 'tasklist /m mostra test_dll.dll no alvo (classico)'

    $t1Lines = Read-Lines $t1.Out
    Show-Lines 'stdout do alvo (classico)' $t1Lines
    Stop-Target $t1

    # 3. manual map (alvo #2)
    Write-Host ''
    Write-Host '== Fase 3: alvo Java #2 - manual map (lab_map --tid worker) =='
    $t2 = Start-JavaTarget 'manual' 800
    Check ($t2.Proc.Id -eq $t2.Pid) "PID do target confere (processo=$($t2.Proc.Id), marcador=$($t2.Pid))"
    Check ($t2.NewTids.Count -eq 1) "uma unica thread nova entre PRE/POST (obtido $($t2.NewTids.Count): $($t2.NewTids -join ','))"
    if ($t2.NewTids.Count -lt 1) { throw 'sem TID de worker para o manual map' }
    $workerTid = $t2.NewTids[0]

    $g2 = Start-Guard $t2.Pid (Join-Path $work 'manual_guard.log') 'manual' 400
    $dll2 = Get-DllLog $t2.Pid
    Remove-Item -LiteralPath $dll2.Path -ErrorAction SilentlyContinue
    $labOut = & $labMap $t2.Pid $dll --tid $workerTid 2>&1 | Out-String
    $labCode = $LASTEXITCODE
    Info ("lab_map: " + $labOut.Trim())
    Check ($labCode -eq 0) "lab_map exit 0 (obtido $labCode)"
    Check ($labOut -match 'flag=0x80000001') 'lab_map flag=0x80000001 (entrypoint executou)'
    Check ($labOut -match 'DllMain_ret=1') 'lab_map DllMain_ret=1'
    Check ($labOut -match ('thread=' + $workerTid)) "lab_map usou a TID da worker ($workerTid)"
    Start-Sleep -Milliseconds 1500
    Stop-Guard $g2

    $g2Lines = Read-Lines $g2.Log
    Show-Lines 'guard (manual map)' $g2Lines
    Check ($g2Lines.Count -eq 0) "guard no manual map = 0 linhas (obtido $($g2Lines.Count))"

    $ack2 = Wait-FileMatch $t2.Out 'WARDEN_RECEBEU .*loader=2' 5000
    Check ($null -ne $ack2) 'alvo Java registrou WARDEN_RECEBEU loader=2'
    $dll2 = Get-DllLog $t2.Pid
    Info ("log da DLL: " + $dll2.Text.Trim())
    Check ($dll2.Text -match 'loader=2') 'log DLL manual map: loader=2'
    Check ($dll2.Text -match 'stage=ack') 'log DLL manual map: stage=ack'
    Check ($dll2.Text -match 'ack=ACK warden v1 seq=1') 'log DLL manual map: ACK do alvo'
    Check ($dll2.Text -match 'lookup=') 'log DLL manual map: lookup registrado'

    $tl2 = (& tasklist /m test_dll.dll /FI "PID eq $($t2.Pid)" 2>&1 | Out-String)
    Check ($tl2 -notmatch 'test_dll\.dll') 'tasklist /m NAO lista test_dll.dll (manual map)'

    $t2Alive = [bool](Get-Process -Id $t2.Pid -ErrorAction SilentlyContinue)
    Check $t2Alive 'alvo continua vivo apos manual map'
    $t2Lines = Read-Lines $t2.Out
    Show-Lines 'stdout do alvo (manual map)' $t2Lines
    Check (($t2Lines -join "`n") -match ('WARDEN_RECEBEU seq=1 pid=' + $t2.Pid + ' tid=' + $workerTid + ' loader=2')) `
        'alvo registrou seq=1/pid/tid da worker/loader=2'
    Stop-Target $t2

    # 4. shellcode remoto (alvo #3)
    Write-Host ''
    Write-Host '== Fase 4: alvo Java #3 - shellcode remoto (sc_injector) =='
    $t3 = Start-JavaTarget 'shellcode' 0
    $g3 = Start-Guard $t3.Pid (Join-Path $work 'sc_guard.log') 'sc' 400
    $scOut = & $scInjector $t3.Pid --hold-ms 2000 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0) 'sc_injector exit 0'
    Info ("sc_injector: " + $scOut.Trim())
    Start-Sleep -Milliseconds 1000
    Stop-Guard $g3
    $g3Lines = Read-Lines $g3.Log
    Show-Lines 'guard (shellcode)' $g3Lines
    $g3Text = ($g3Lines -join "`n")
    Check ($g3Text -match '\[thread\] THREAD_INJETADA_CODIGO_A_MAO') 'guard shellcode: THREAD_INJETADA_CODIGO_A_MAO'
    Check ($g3Text -match '\[handle\] PROGRAMA_COM_ACESSO_DE_ESCRITA') 'guard shellcode: PROGRAMA_COM_ACESSO_DE_ESCRITA'
    Stop-Target $t3

    # 5. cliente invalido: DLL em processo sem JVM (powershell oculto)
    Write-Host ''
    Write-Host '== Fase 5: cliente invalido (DLL em processo sem JVM) =='
    $psOut = Join-Path $work 'ps_hidden.out.txt'
    $psErr = Join-Path $work 'ps_hidden.err.txt'
    $script:PsProc = Start-Process -FilePath 'powershell.exe' `
        -ArgumentList '-NoProfile -Command "Start-Sleep -Seconds 60"' `
        -WindowStyle Hidden -RedirectStandardOutput $psOut -RedirectStandardError $psErr -PassThru
    Start-Sleep -Milliseconds 1000
    $psPid = $script:PsProc.Id
    $psAlive0 = [bool](Get-Process -Id $psPid -ErrorAction SilentlyContinue)
    Check $psAlive0 "powershell oculto iniciado (pid $psPid)"

    $psDllPath = Join-Path $tempDir ("warden_dll_" + $psPid + ".log")
    Remove-Item -LiteralPath $psDllPath -ErrorAction SilentlyContinue
    $niOut = & $injector $psPid $dll 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0) 'injector no cliente sem JVM exit 0'
    Start-Sleep -Milliseconds 700
    $psAlive1 = [bool](Get-Process -Id $psPid -ErrorAction SilentlyContinue)
    Check $psAlive1 'processo sem JVM continua vivo apos DllMain'
    $psLog = Read-TextFile $psDllPath
    Info ("log da DLL: " + $psLog.Trim())
    Check ($psLog -match 'stage=no_jvm') 'cliente invalido: stage=no_jvm'
    Check ($psLog -match 'loader=1') 'cliente invalido: loader=1'
    Check ($psLog -notmatch 'ack=') 'cliente invalido: sem campo ack (nenhum ACK)'
    if ($psAlive1) { Stop-Process -Id $psPid -Force -ErrorAction SilentlyContinue }
    $script:PsProc = $null
} catch {
    Check $false ("excecao durante a integracao: " + $_.Exception.Message)
} finally {
    foreach ($g in $script:Guards) {
        if ($g -and -not $g.HasExited) {
            try { Stop-Process -Id $g.Id -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    foreach ($t in $script:Targets) {
        if ($t -and -not $t.HasExited) {
            try { Stop-Process -Id $t.Id -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    if ($script:PsProc -and -not $script:PsProc.HasExited) {
        try { Stop-Process -Id $script:PsProc.Id -Force -ErrorAction SilentlyContinue } catch { }
    }
}

Write-Host ''
if ($script:Fails -gt 0) {
    Write-Host 'Falhas:'
    foreach ($m in $script:FailMsgs) { Write-Host "  - $m" }
}
Write-Host ("RESULTADO: " + $(if ($script:Fails -eq 0) { 'PASS' } else { 'FAIL' }) +
            " - $($script:Checks) checks, $($script:Fails) falhas")
Write-Host "logs: $work"
exit $(if ($script:Fails -eq 0) { 0 } else { 1 })
