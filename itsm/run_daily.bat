@echo off
rem PolicyPulse ITSM - daily unattended run (for Windows Task Scheduler).
rem Runs "python -m itsm daily" from the repository root and appends all output
rem to itsm\logs\daily_YYYY-MM-DD.log. The exit code is passed on to the
rem scheduler: 0 ok, 3 finished with warnings, 2 authentication failure, 1 fatal.
rem Extra arguments are passed through, e.g.  run_daily.bat --dry-run
rem Set PYTHON to a full path if "python" is not on the PATH of the task account.

setlocal
cd /d "%~dp0.." || exit /b 1
if not defined PYTHON set "PYTHON=python"

rem Date as YYYY-MM-DD, independent of the Windows date format
set "D="
for /f "usebackq delims=" %%d in (`powershell -NoProfile -Command "Get-Date -Format yyyy-MM-dd"`) do set "D=%%d"
if not defined D set "D=unknown-date"

set "LOGDIR=%~dp0logs"
if not exist "%LOGDIR%" mkdir "%LOGDIR%"
set "LOG=%LOGDIR%\daily_%D%.log"

echo ===== %DATE% %TIME%  start: %PYTHON% -m itsm daily %* >> "%LOG%"
"%PYTHON%" -m itsm daily %* >> "%LOG%" 2>&1
set "RC=%ERRORLEVEL%"
echo ===== %DATE% %TIME%  end: exit code %RC% >> "%LOG%"

endlocal & exit /b %RC%
