@echo off
rem Quick offline self-test on each lab laptop: package integrity, environment, and the unit tests.
cd /d "%~dp0.."
".venv\Scripts\python.exe" tools\diagnose.py --verify
".venv\Scripts\python.exe" -m pytest tests\unit -q -p no:cacheprovider
