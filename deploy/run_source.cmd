@echo off
rem Laptop A: SecureVoice Source (load the same .svkey as the Destination, LAN lab mode, connect to the RELAY's IP).
cd /d "%~dp0.."
".venv\Scripts\python.exe" tools\run_gui.py --role source
