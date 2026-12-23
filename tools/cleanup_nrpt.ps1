$ErrorActionPreference = 'Continue'

Write-Host "============================================================"
Write-Host "  1. Полная очистка старого сетевого AI Unlocker"
Write-Host "============================================================"
Write-Host ""

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $isAdmin) {
    Write-Host "Запрашиваю права администратора..." -ForegroundColor Cyan
    $proc = Start-Process -FilePath "powershell.exe" -Verb RunAs -Wait -PassThru -ArgumentList @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "`"$PSCommandPath`""
    )
    exit $proc.ExitCode
}

Write-Host "[1/5] Останавливаю и удаляю задачу Планировщика AG Unlocker DNS..."
$task = Get-ScheduledTask -TaskName 'AG Unlocker DNS' -ErrorAction SilentlyContinue
if ($task) {
    Stop-ScheduledTask -TaskName 'AG Unlocker DNS' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'AG Unlocker DNS' -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "[OK] Задача AG Unlocker DNS удалена." -ForegroundColor Green
} else {
    Write-Host "[OK] Задачи AG Unlocker DNS уже нет." -ForegroundColor Green
}

Write-Host "[2/5] Завершаю процесс ag_dns.exe и удаляю C:\ProgramData\AGUnlocker..."
$procs = @(Get-Process -Name ag_dns -ErrorAction SilentlyContinue)
if ($procs.Count -gt 0) {
    Stop-Process -Name ag_dns -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    Write-Host "[OK] Остановлено процессов ag_dns: $($procs.Count)" -ForegroundColor Green
} else {
    Write-Host "[OK] Процесс ag_dns не запущен." -ForegroundColor Green
}

if (Test-Path 'C:\ProgramData\AGUnlocker') {
    Remove-Item -Path 'C:\ProgramData\AGUnlocker' -Recurse -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path 'C:\ProgramData\AGUnlocker')) {
        Write-Host "[OK] Папка C:\ProgramData\AGUnlocker удалена." -ForegroundColor Green
    } else {
        Write-Host "[WARN] Не удалось полностью удалить C:\ProgramData\AGUnlocker (перезагрузите ПК и повторите)." -ForegroundColor Yellow
    }
} else {
    Write-Host "[OK] Папки C:\ProgramData\AGUnlocker уже нет." -ForegroundColor Green
}

Write-Host "[3/5] Удаляю переменную среды AG_LS_PROXY..."
$uProxy = [Environment]::GetEnvironmentVariable('AG_LS_PROXY', 'User')
$mProxy = [Environment]::GetEnvironmentVariable('AG_LS_PROXY', 'Machine')
if ($uProxy -or $mProxy) {
    [Environment]::SetEnvironmentVariable('AG_LS_PROXY', $null, 'User')
    [Environment]::SetEnvironmentVariable('AG_LS_PROXY', $null, 'Machine')
    Remove-Item Env:AG_LS_PROXY -ErrorAction SilentlyContinue
    Write-Host "[OK] Переменная AG_LS_PROXY удалена." -ForegroundColor Green
} else {
    Write-Host "[OK] Переменной AG_LS_PROXY уже нет." -ForegroundColor Green
}

Write-Host "[4/5] Удаляю правила NRPT с меткой AG_UNLOCKER_NRPT_V2 и очищаю кэш DNS..."
$rules = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'AG_UNLOCKER_NRPT_V2' })
if ($rules.Count -gt 0) {
    $rules | Remove-DnsClientNrptRule -Force
    Write-Host "[OK] Удалено правил NRPT: $($rules.Count)" -ForegroundColor Green
} else {
    Write-Host "[OK] Старых правил AG_UNLOCKER_NRPT_V2 уже нет." -ForegroundColor Green
}

ipconfig /flushdns | Out-Null

Write-Host "[5/5] Проверяю файл hosts на записи Google / Gemini..."
$hostsPath = "C:\Windows\System32\drivers\etc\hosts"
if (Test-Path $hostsPath) {
    $bad = @(Get-Content $hostsPath -ErrorAction SilentlyContinue | Where-Object {
        $_ -match '^\s*[^#].*(gemini\.google|googleapis\.com|antigravity)'
    })
    if ($bad.Count -gt 0) {
        Write-Host "[WARN] В файле hosts найдены строки (удалите их вручную от имени администратора):" -ForegroundColor Yellow
        $bad | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
    } else {
        Write-Host "[OK] В файле hosts лишних записей Google/Gemini нет." -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "=== Итог проверки ===" -ForegroundColor Cyan
Write-Host "Процесс ag_dns             : $(@(Get-Process -Name ag_dns -ErrorAction SilentlyContinue).Count)"
Write-Host "Задача AG Unlocker DNS     : $(@(Get-ScheduledTask -TaskName 'AG Unlocker DNS' -ErrorAction SilentlyContinue).Count)"
Write-Host "Папка AGUnlocker осталась  : $(Test-Path 'C:\ProgramData\AGUnlocker')"
Write-Host "AG_LS_PROXY (User/Machine) : '$([Environment]::GetEnvironmentVariable('AG_LS_PROXY', 'User'))' / '$([Environment]::GetEnvironmentVariable('AG_LS_PROXY', 'Machine'))'"
Write-Host "Правила NRPT               : $(@(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'AG_UNLOCKER_NRPT_V2' }).Count)"
Write-Host ""
Write-Host "Готово! Перезагрузите ПК (или перезапустите браузер) и удалите расширение AI Unlocker, если оно было установлено." -ForegroundColor Cyan
Read-Host "Нажмите Enter для закрытия"
