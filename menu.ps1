# Меню управления redactrail: запуск, остановка, перезапуск, статус, логи, удаление.
# Запуск: .\menu.cmd  или  powershell -ExecutionPolicy Bypass -File .\menu.ps1
# Для скриптов: -Action start|stop|restart|status|logs|admin|autostart|noautostart|uninstall
param(
    [ValidateSet("menu", "start", "stop", "restart", "status", "logs", "admin", "autostart", "noautostart", "uninstall")]
    [string]$Action = "menu"
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$proxyPort = 8787
$adminPort = 8788

function Write-Head([string]$Text) {
    Write-Host ""
    Write-Host "== $Text ==" -ForegroundColor Cyan
}

function Get-Python {
    $candidates = @()
    if ($env:REDACTRAIL_PYTHON) { $candidates += $env:REDACTRAIL_PYTHON }
    $candidates += (Join-Path $env:USERPROFILE ".dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe")
    $onPath = Get-Command python -ErrorAction SilentlyContinue
    if ($onPath) { $candidates += $onPath.Source }
    foreach ($candidate in $candidates) {
        if (-not (Test-Path $candidate)) { continue }
        $version = & $candidate --version 2>&1
        if ($LASTEXITCODE -ne 0) { continue }
        if ($version -notmatch "Python (\d+)\.(\d+)") { continue }
        $major = [int]$Matches[1]
        $minor = [int]$Matches[2]
        if ($major -lt 3 -or ($major -eq 3 -and $minor -lt 12)) { continue }
        return $candidate
    }
    return $null
}

function Get-Listener([int]$Port) {
    $connection = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($connection) { return [int]$connection.OwningProcess }
    return 0
}

function Test-Health {
    try {
        $response = Invoke-WebRequest -Uri "http://127.0.0.1:$proxyPort/health" -UseBasicParsing -TimeoutSec 2
        return $response.StatusCode -eq 200
    } catch {
        return $false
    }
}

function Get-AutostartState {
    $task = Get-ScheduledTask -TaskName "redactrail" -ErrorAction SilentlyContinue
    if ($task) { return "есть" }
    return "нет"
}

function Show-Status {
    $proxyPid = Get-Listener $proxyPort
    $adminPid = Get-Listener $adminPort
    $health = "не отвечает"
    if (Test-Health) { $health = "ok" }
    Write-Host ("  прокси  127.0.0.1:{0}  {1}" -f $proxyPort, $(if ($proxyPid) { "PID $proxyPid" } else { "остановлен" }))
    Write-Host ("  админка 127.0.0.1:{0}  {1}" -f $adminPort, $(if ($adminPid) { "PID $adminPid" } else { "остановлена" }))
    Write-Host ("  health: {0}; автозапуск: {1}" -f $health, (Get-AutostartState))
}

function Start-Redactrail {
    $existing = Get-Listener $proxyPort
    if ($existing) {
        Write-Host "Прокси уже запущен (PID $existing)."
        return $true
    }
    $python = Get-Python
    if (-not $python) {
        Write-Host "Python 3.12+ не найден. Задайте REDACTRAIL_PYTHON." -ForegroundColor Red
        return $false
    }
    $windowless = Join-Path (Split-Path -Parent $python) "pythonw.exe"
    $exe = if (Test-Path $windowless) { $windowless } else { $python }
    Write-Host "Запускаю: $exe"
    Start-Process -FilePath $exe -ArgumentList @(
        "-m", "redactrail.app",
        "--root", $root,
        "--proxy-port", "$proxyPort",
        "--admin-port", "$adminPort"
    ) -WorkingDirectory $root -WindowStyle Hidden | Out-Null
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        Start-Sleep -Milliseconds 500
        if (Test-Health) {
            Write-Host "Готово: http://127.0.0.1:$proxyPort/health" -ForegroundColor Green
            Write-Host "Админка: http://127.0.0.1:$adminPort/"
            return $true
        }
    }
    Write-Host "Прокси не ответил за 30 секунд. Последние строки state\app.log:" -ForegroundColor Red
    $log = Join-Path $root "state\app.log"
    if (Test-Path $log) { Get-Content $log -Tail 5 | ForEach-Object { Write-Host "  $_" } }
    return $false
}

function Stop-Redactrail {
    param([switch]$SkipConfirm)
    $owners = @()
    foreach ($port in @($proxyPort, $adminPort)) {
        $owner = Get-Listener $port
        if ($owner -gt 0) { $owners += $owner }
    }
    $owners = $owners | Sort-Object -Unique
    if (-not $owners) {
        Write-Host "Прокси не запущен."
        return $true
    }
    if (-not $SkipConfirm) {
        $answer = Read-Host ("Остановить процесс(ы) {0}? [y/N]" -f ($owners -join ", "))
        if ($answer -notmatch "^(y|Y|д|Д)") {
            Write-Host "Отменено."
            return $false
        }
    }
    $ok = $true
    foreach ($owner in $owners) {
        try {
            $process = Get-Process -Id $owner -ErrorAction Stop
            if ($process.ProcessName -match "python") {
                Stop-Process -Id $owner -Force
                Write-Host "Остановлен PID $owner"
            } else {
                Write-Host "Порт занят не python ($($process.ProcessName), PID $owner) — не трогаю." -ForegroundColor Yellow
                $ok = $false
            }
        } catch {
            Write-Host "Не удалось остановить PID $owner : $($_.Exception.Message)" -ForegroundColor Red
            $ok = $false
        }
    }
    Start-Sleep -Milliseconds 700
    if (Test-Health) {
        Write-Host "Прокси всё ещё отвечает." -ForegroundColor Red
        return $false
    }
    return $ok
}

function Restart-Redactrail {
    if (-not (Stop-Redactrail -SkipConfirm)) {
        Write-Host "Перезапуск отменён: не удалось остановить." -ForegroundColor Red
        return $false
    }
    return (Start-Redactrail)
}

function Show-Logs {
    $shown = $false
    foreach ($name in @("state\app.log", "state\proxy.log", "state\admin.log")) {
        $path = Join-Path $root $name
        if (Test-Path $path) {
            Write-Host "--- $name ---" -ForegroundColor DarkGray
            Get-Content $path -Tail 10
            $shown = $true
        }
    }
    if (-not $shown) { Write-Host "Журналов пока нет: state\*.log" }
}

function Invoke-Uninstall {
    $answer = Read-Host "Удалить redactrail из $root? [y/N]"
    if ($answer -notmatch "^(y|Y|д|Д)") {
        Write-Host "Отменено."
        return
    }
    $purge = Read-Host "Удалить и данные (policy.json, state, audit)? [y/N]"
    $arguments = @("-InstallDir", $root, "-Force")
    if ($purge -match "^(y|Y|д|Д)") { $arguments += "-Purge" }
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "uninstall.ps1") @arguments
}

function Show-Menu {
    while ($true) {
        Write-Host ""
        Write-Host "=== redactrail: меню ===" -ForegroundColor Cyan
        Show-Status
        Write-Host ""
        Write-Host "  1) Запустить"
        Write-Host "  2) Остановить"
        Write-Host "  3) Перезапустить"
        Write-Host "  4) Открыть админку"
        Write-Host "  5) Показать логи"
        Write-Host "  6) Включить автозапуск"
        Write-Host "  7) Выключить автозапуск"
        Write-Host "  8) Удалить"
        Write-Host "  0) Выход"
        Write-Host ""
        $choice = Read-Host "Выбор"
        switch ($choice) {
            "1" { Start-Redactrail | Out-Null }
            "2" { Stop-Redactrail | Out-Null }
            "3" { Restart-Redactrail | Out-Null }
            "4" { Start-Process "http://127.0.0.1:$adminPort/" }
            "5" { Show-Logs }
            "6" { & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\install-autostart.ps1") }
            "7" { & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\uninstall-autostart.ps1") }
            "8" { Invoke-Uninstall }
            "0" { return }
            default { Write-Host "Не понял выбор." -ForegroundColor Yellow }
        }
    }
}

switch ($Action) {
    "start" { if (-not (Start-Redactrail)) { exit 1 } }
    "stop" { if (-not (Stop-Redactrail -SkipConfirm)) { exit 1 } }
    "restart" { if (-not (Restart-Redactrail)) { exit 1 } }
    "status" { Show-Status }
    "logs" { Show-Logs }
    "admin" { Start-Process "http://127.0.0.1:$adminPort/" }
    "autostart" { & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\install-autostart.ps1") }
    "noautostart" { & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "scripts\uninstall-autostart.ps1") }
    "uninstall" { Invoke-Uninstall }
    default { Show-Menu }
}
