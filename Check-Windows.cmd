@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "ps=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
echo Run on an isolated Windows 11 test PC as a standard user.
if not exist "%ps%" (
    echo Windows PowerShell 5.1 is missing.
    set "result=1"
    goto done
)
"%ps%" -NoLogo -NoProfile -NonInteractive -STA -File "%~dp0Test-Windows.ps1"
set "result=%errorlevel%"
if not "%result%"=="0" echo Windows checks did not finish successfully. Review the error above.
:done
if /I not "%~1"=="-NoPause" pause
exit /b %result%
