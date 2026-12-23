@echo off
chcp 65001 >nul
cd /d "%~dp0"
set AG_LANG=en

echo ============================================================
echo   6. Проверка и адаптация ядра под новое обновление Antigravity
echo ============================================================
echo.

where node >nul 2>&1
if errorlevel 1 goto :no_node

set "TARGET_PATH=%~1"
if not "%TARGET_PATH%"=="" goto :run_check

echo Вставьте путь к папке официального Antigravity или к файлу language_server.exe
echo или просто нажмите Enter для автоматического поиска на ПК:
echo.
set /p TARGET_PATH=Путь: 

:run_check
echo.
if not defined TARGET_PATH goto :run_auto
set "TARGET_PATH=%TARGET_PATH:"=%"
if "%TARGET_PATH%"=="" goto :run_auto
node tools\inspect_update.js "%TARGET_PATH%"
goto :done

:run_auto
node tools\inspect_update.js
goto :done

:no_node
echo [ERROR] Node.js не найден в системе! Установите Node.js 18.18+.
echo.
pause
exit /b 1

:done
echo.
pause
