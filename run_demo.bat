@echo off
REM Qrypta one-click demo: relay + two clients
cd /d "%~dp0"
if exist .venv\Scripts\activate.bat call .venv\Scripts\activate.bat
start "Qrypta relay" cmd /k python -m qrypta relay --port 5000
timeout /t 2 /nobreak >nul
start "Qrypta - alice" cmd /k python -m qrypta client --data alice_data --port 8101
start "Qrypta - bob" cmd /k python -m qrypta client --data bob_data --port 8102
timeout /t 3 /nobreak >nul
start "" http://127.0.0.1:8101
start "" http://127.0.0.1:8102
echo Qrypta running. Close the three console windows to stop.
