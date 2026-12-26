@echo off
chcp 65001 >nul
title featqrem - Setup
cd /d "%~dp0"
where python >nul 2>nul
if not errorlevel 1 (
    python main.py --settings
    if errorlevel 1 pause
    goto :end
)
if exist "featqrem.exe" (
    "featqrem.exe" --settings
    goto :end
)
echo Python and featqrem.exe not found!
pause
:end
