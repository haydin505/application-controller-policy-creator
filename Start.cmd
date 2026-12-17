@echo off
setlocal
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "ps=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%ps%" -NoLogo -NoProfile -STA -File "%~dp0Studio.ps1"
if errorlevel 1 (
 echo Policy Studio did not start. See README.md for requirements and troubleshooting.
 pause
)
