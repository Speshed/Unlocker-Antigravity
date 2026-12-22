$ErrorActionPreference = 'Continue'

Write-Host "============================================================"
Write-Host "  1. Очистка старого сетевого AI Unlocker (NRPT + DNS)"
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

Write-Host "Удаляю правила NRPT с меткой AG_UNLOCKER_NRPT_V2..."
$rules = Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'AG_UNLOCKER_NRPT_V2' }
if ($rules) {
    $rules | Remove-DnsClientNrptRule -Force
    Write-Host "[OK] Удалено правил NRPT: $($rules.Count)" -ForegroundColor Green
} else {
    Write-Host "[OK] Старых правил AG_UNLOCKER_NRPT_V2 уже нет." -ForegroundColor Green
}

Write-Host "Очищаю кэш DNS..."
ipconfig /flushdns | Out-Null

$left = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'AG_UNLOCKER_NRPT_V2' }).Count
if ($left -eq 0) {
    Write-Host "[OK] Проверка NRPT пройдена: 0 оставшихся правил." -ForegroundColor Green
} else {
    Write-Host "[WARN] Осталось правил NRPT: $left" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Проверяю файл hosts на записи Google / Gemini..."
$hostsPath = "C:\Windows\System32\drivers\etc\hosts"
if (Test-Path $hostsPath) {
    $bad = Get-Content $hostsPath -ErrorAction SilentlyContinue | Where-Object {
        $_ -match '^\s*[^#].*(gemini\.google|googleapis\.com|antigravity)'
    }
    if ($bad) {
        Write-Host "[WARN] В файле hosts найдены строки (удалите их вручную от имени администратора):" -ForegroundColor Yellow
        $bad | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
    } else {
        Write-Host "[OK] В файле hosts лишних записей Google/Gemini нет." -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "Готово! Если браузер был открыт - перезапустите его." -ForegroundColor Cyan
Read-Host "Нажмите Enter для закрытия"
