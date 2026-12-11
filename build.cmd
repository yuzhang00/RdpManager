@echo off
setlocal
rem One-click build: uses the .NET Framework 4 compiler shipped with Windows.
rem No Visual Studio, no SDK, no NuGet, no network required.

set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo [ERROR] csc.exe not found. .NET Framework 4 is required.
  pause & exit /b 1
)
rem A GitHub clone ships the icon as a base64 text asset; restore it when needed.
if not exist "%~dp0RdpManager.ico" (
  if exist "%~dp0RdpManager.ico.b64" (
    echo Restoring RdpManager.ico from base64 asset ...
    certutil -decode -f "%~dp0RdpManager.ico.b64" "%~dp0RdpManager.ico" >nul
  )
)
if not exist "%~dp0RdpManager.ico" (
  echo [ERROR] RdpManager.ico not found - keep the icon file next to build.cmd.
  if not "%~1"=="quiet" pause
  exit /b 1
)
if not exist "%~dp0app.manifest" (
  echo [ERROR] app.manifest not found - keep the DPI manifest next to build.cmd.
  if not "%~1"=="quiet" pause
  exit /b 1
)

echo Compiling RdpManager.cs ...
"%CSC%" /nologo /target:winexe /optimize+ /debug- /codepage:65001 ^
  /win32icon:"%~dp0RdpManager.ico" ^
  /win32manifest:"%~dp0app.manifest" ^
  /out:"%~dp0RdpManager.exe" ^
  /r:System.dll /r:System.Core.dll /r:System.Data.dll ^
  /r:System.Drawing.dll /r:System.Windows.Forms.dll ^
  /r:System.Security.dll /r:System.Xml.dll ^
  "%~dp0RdpManager.cs"

if errorlevel 1 (
  echo.
  echo [FAILED] Build errors listed above.
  if not "%~1"=="quiet" pause
  exit /b 1
)
echo.
echo [OK] Built: %~dp0RdpManager.exe
echo      Double-click it to run. Config file servers.xml is created next to it.
if not "%~1"=="quiet" pause
exit /b 0
