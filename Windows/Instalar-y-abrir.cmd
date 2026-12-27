@echo off
cd /d "%~dp0"
where py >nul 2>nul || (echo Instala Python 3 de python.org primero. & pause & exit /b 1)
py -3 -m venv .venv || (pause & exit /b 1)
.venv\Scripts\python.exe -m pip install -r requirements.txt || (pause & exit /b 1)
.venv\Scripts\python.exe server.py
pause
