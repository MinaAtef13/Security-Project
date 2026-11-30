@echo off
rem Laptop B: SecureVoice keyless Lab relay. This laptop must NOT have any .svkey file.
cd /d "%~dp0.."
".venv\Scripts\python.exe" tools\diagnose.py --role relay --quick
".venv\Scripts\python.exe" tools\run_gui.py --role relay
