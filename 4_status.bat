@echo off
chcp 65001 >nul
cd /d "%~dp0"
set AG_LANG=en

echo ============================================================
echo   4. Статус AntiGravity-Unlocked и автопочинки
echo ============================================================
echo.
node unlock.js status
echo.
echo --- Статус фоновой автопочинки ---
node unlock.js schedule-status
echo.
pause
