@echo off
rem SecureVoice offline install (no internet needed). Run from the unzipped release folder:
rem     deploy\install.cmd
rem Creates .venv next to this release, installs the pinned wheels from wheelhouse\, creates the
rem synthetic WAV fixtures and runs the diagnostics (package integrity + environment).
setlocal
cd /d "%~dp0.."
set PIP_DISABLE_PIP_VERSION_CHECK=1
set PY=
py -3.12 -c "import sys; assert sys.maxsize > 2**32" >nul 2>nul && set PY=py -3.12
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set PY="%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY if exist "%ProgramFiles%\Python312\python.exe" set PY="%ProgramFiles%\Python312\python.exe"
if not defined PY (
  echo ERROR: Python 3.12 64-bit was not found.
  echo Install it first ^(python-3.12.10-amd64.exe, "Add python.exe to PATH" optional^), then run this again.
  exit /b 1
)
echo Using %PY%
%PY% deploy\preflight.py || exit /b 1
if not exist .venv\Scripts\python.exe (
  %PY% -m venv .venv || exit /b 1
)
.venv\Scripts\python.exe -m pip install --no-index --find-links wheelhouse -r requirements-dev.txt || exit /b 1
.venv\Scripts\python.exe tools\audio_demo.py make-fixtures
.venv\Scripts\python.exe tools\diagnose.py --verify
echo.
echo Install finished. Next: deploy\selftest.cmd, then deploy\run_destination.cmd / run_relay.cmd / run_source.cmd
endlocal
