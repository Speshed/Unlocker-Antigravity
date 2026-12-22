@echo off
chcp 65001 >nul
cd /d "%~dp0"
set AG_LANG=en
set AG_NO_OPEN_BROWSER=1

echo ============================================================
echo   2. Разблокировка и обновление патча AntiGravity-Unlocked
echo ============================================================
echo.

where node >nul 2>&1
if errorlevel 1 goto :no_node

echo Закрываю запущенные процессы Antigravity...
taskkill /F /IM Antigravity.exe >nul 2>&1
taskkill /F /IM "Antigravity IDE.exe" >nul 2>&1
taskkill /F /IM language_server_windows_x64.exe >nul 2>&1
taskkill /F /IM agy.exe >nul 2>&1

echo.
echo Запускаю патчер - соберу копию Antigravity-Unlocked и ярлык...
echo.
node unlock.js unlock --create-shortcut
if errorlevel 1 goto :failed

echo.
echo Готово! Запускайте Antigravity через ярлык Antigravity-Unlocked
echo при включенном вашем обычном VPN.
echo.
pause
exit /b 0

:no_node
echo [ERROR] Node.js не найден в системе!
echo Установите Node.js версии 18.18+ командой в PowerShell:
echo   winget install OpenJS.NodeJS.LTS
echo или скачайте с https://nodejs.org/
echo.
pause
exit /b 1

:failed
echo.
echo [ERROR] Патчер завершился с ошибкой. Скопируйте текст выше и пришлите мне.
echo.
pause
exit /b 1
