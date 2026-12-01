@echo off
rem Gelistirme kopyasi: kurulu Gozcu.exe (8799) ile cakismadan 8899'da, repo icindeki .venv ile calisir.
rem Veriler repo klasorune yazilir (exe'nin %LOCALAPPDATA%\Gozcu klasorune dokunmaz). Telegram kapali.
rem Yonetici olarak calistirmak icin:  dev.bat admin
chcp 65001 >nul
cd /d "%~dp0"
if /i "%~1"=="admin" (
  powershell -NoProfile -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList '/c','\"%~dp0dev.bat\"' -Verb RunAs"
  exit /b
)
if not exist ".venv\Scripts\python.exe" (
  echo .venv olusturuluyor...
  python -m venv .venv || exit /b 1
  ".venv\Scripts\python.exe" -m pip install -q -r requirements.txt || exit /b 1
)
set GOZCU_NO_NOTIFY=1
title Gozcu DEV (8899)
".venv\Scripts\python.exe" sysdash.py --port 8899 %2 %3
pause
