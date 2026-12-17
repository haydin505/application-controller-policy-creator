@echo off
setlocal
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "ps=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%ps%" -NoLogo -NoProfile -STA -File "%~dp0Test-Windows.ps1"
set "result=%errorlevel%"
if not "%result%"=="0" echo Windows checks did not finish successfully. Review the error above.
pause
exit /b %result%
