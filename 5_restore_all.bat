@echo off
chcp 65001 >nul
cd /d "%~dp0"
set AG_LANG=en

echo ============================================================
echo   5. Полный откат и удаление AntiGravity-Unlocked
echo ============================================================
echo.
echo Закрываю Antigravity...
taskkill /F /IM Antigravity.exe >nul 2>&1
taskkill /F /IM "Antigravity IDE.exe" >nul 2>&1
taskkill /F /IM language_server_windows_x64.exe >nul 2>&1
taskkill /F /IM agy.exe >nul 2>&1

echo Удаляю фоновую задачу автопочинки...
node unlock.js uninstall-schedule

echo Откатываю патчи и удаляю копию Antigravity-Unlocked...
node unlock.js restore --include-desktop

echo.
echo Всё возвращено в исходное состояние.
echo.
pause
