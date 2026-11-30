@echo off
rem Laptop C: SecureVoice Destination (load the .svkey, choose LAN lab mode, select this laptop's IP, Listen).
cd /d "%~dp0.."
".venv\Scripts\python.exe" tools\run_gui.py --role destination
