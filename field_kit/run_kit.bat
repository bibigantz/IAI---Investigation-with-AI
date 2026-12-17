@echo off
setlocal
pushd "%~dp0"

"%SystemRoot%\System32\net.exe" session >nul 2>nul
if %errorlevel% neq 0 (
    echo [!] Not running as Administrator -- some artifacts ($MFT, SAM/SECURITY
    echo     hives, Autoruns^) will be skipped. Recommended: right-click this
    echo     file and choose "Run as administrator" instead.
    echo.
    "%SystemRoot%\System32\timeout.exe" /t 4 >nul
)

"%~dp0run_kit.exe" %*
set "EXIT_CODE=%errorlevel%"
popd
exit /b %EXIT_CODE%
