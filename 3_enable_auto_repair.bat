@echo off
chcp 65001 >nul
cd /d "%~dp0"
set AG_LANG=en
set AG_NO_OPEN_BROWSER=1

echo ============================================================
echo   3. Включение автопочинки после обновлений Antigravity
echo ============================================================
echo.

where node >nul 2>&1
if errorlevel 1 goto :no_node

echo Устанавливаю фоновую задачу в Планировщик Windows каждые 10 мин...
echo.
node unlock.js install-schedule --interval-minutes 10
echo.
echo --- Проверка задачи ---
node unlock.js schedule-status
echo.
pause
exit /b 0

:no_node
echo [ERROR] Node.js не найден в системе! Установите Node.js 18.18+.
echo.
pause
exit /b 1
