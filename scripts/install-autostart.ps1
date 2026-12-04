<#
Регистрирует автозапуск единого приложения redactrail (прокси + админка).

    powershell -ExecutionPolicy Bypass -File scripts\install-autostart.ps1
    powershell -ExecutionPolicy Bypass -File scripts\install-autostart.ps1 -AuditTime "04:30"
    powershell -ExecutionPolicy Bypass -File scripts\install-autostart.ps1 -NoAudit

Приложение запускается через pythonw.exe: без консольного окна и без браузера.
Браузер открывается только вручную — http://127.0.0.1:8788/
#>

param(
    [string]$AuditTime = "03:00",
    [switch]$NoAudit
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

# Ищем настоящий Python 3.12+: запускаем кандидата, а не доверяем Test-Path.
# В PATH на Windows может стоять заглушка Microsoft Store: у неё есть и
# python.exe, и pythonw.exe, но версии нет.
function Test-Python312([string]$Exe) {
    if (-not (Test-Path $Exe)) { return $false }
    try {
        $out = & $Exe -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -ne 0) { return $false }
        $parts = ("$out".Trim() -split '\.')
        return ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 12)
    } catch { return $false }
}

$candidates = @()
if ($env:REDACTRAIL_PYTHON) { $candidates += $env:REDACTRAIL_PYTHON }
$candidates += (Join-Path $env:USERPROFILE '.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe')
$onPath = Get-Command python -ErrorAction SilentlyContinue
if ($onPath) { $candidates += $onPath.Source }

$python = $null
foreach ($candidate in $candidates) {
    if (Test-Python312 $candidate) { $python = $candidate; break }
}

if (-not $python) {
    Write-Error 'Python 3.12+ не найден (в PATH может быть заглушка Microsoft Store). Задайте REDACTRAIL_PYTHON или установите Python с python.org.'
    exit 2
}

# Без pythonw задача запускалась бы с окном консоли; окно скроет планировщик.
$pythonw = Join-Path (Split-Path -Parent $python) 'pythonw.exe'
if (-not (Test-Path $pythonw)) { $pythonw = $python }

# Совместимость с прежним именем: убираем старые задачи автозапуска.
foreach ($legacy in @('redactrail-supervisor', 'privacy-proxy', 'privacy-proxy-supervisor', 'privacy-proxy-audit')) {
    $old = Get-ScheduledTask -TaskName $legacy -ErrorAction SilentlyContinue
    if ($null -ne $old) {
        Unregister-ScheduledTask -TaskName $legacy -Confirm:$false
        Write-Host "старая задача $legacy удалена"
    }
}

$taskName = 'redactrail'
$action = New-ScheduledTaskAction `
    -Execute $pythonw `
    -Argument "-m redactrail.app --root `"$root`"" `
    -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask `
    -TaskName $taskName `
    -Action $action `
    -Trigger $trigger `
    -Settings $settings `
    -Description 'redactrail: прокси и админка одним процессом, без окон и браузера' `
    -Force | Out-Null

Write-Host "задача $taskName зарегистрирована (запуск при входе)"
Write-Host "запустить сейчас: Start-ScheduledTask -TaskName $taskName"
Write-Host "админка: http://127.0.0.1:8788/"

if (-not $NoAudit) {
    $auditName = 'redactrail-audit'
    $auditAction = New-ScheduledTaskAction `
        -Execute 'cmd.exe' `
        -Argument "/c `"$root\review.cmd`" --days 1 --limit 50" `
        -WorkingDirectory $root
    $auditTrigger = New-ScheduledTaskTrigger -Daily -At $AuditTime
    $auditSettings = New-ScheduledTaskSettingsSet `
        -StartWhenAvailable `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Hours 4)
    Register-ScheduledTask `
        -TaskName $auditName `
        -Action $auditAction `
        -Trigger $auditTrigger `
        -Settings $auditSettings `
        -Description 'redactrail: ночной аудит сессий локальной моделью' `
        -Force | Out-Null
    Write-Host "задача $auditName зарегистрирована (каждый день в $AuditTime)"
}
