@echo off
chcp 65001 >nul
title Build featqrem.exe
cd /d "%~dp0"
echo [1/2] Building featqrem.exe with PyInstaller...
python -m PyInstaller --noconfirm --clean --onefile --console --name "featqrem" --icon="assets\featqrem.ico" --version-file="assets\version_info.txt" --hidden-import=pycaw.pycaw --hidden-import=comtypes.stream --hidden-import=pyttsx3.drivers --hidden-import=pyttsx3.drivers.sapi5 --hidden-import=pythoncom --hidden-import=win32com.client --hidden-import=mss.windows --collect-submodules=rich main.py
if errorlevel 1 (
    echo Build failed!
    pause
    exit /b 1
)
echo [2/2] Copying featqrem.exe...
copy /y "dist\featqrem.exe" "featqrem.exe" >nul
echo.
echo Done! Created: %~dp0featqrem.exe
echo Double-click featqrem.exe or START.bat to launch.
pause
