@echo off
rem Reuse an x64 developer prompt, or discover any VS edition with the C++ toolchain.
if /i "%VSCMD_ARG_TGT_ARCH%"=="x64" (
    where cl >nul 2>&1
    if not errorlevel 1 exit /b 0
)
set "SPT_VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%SPT_VSWHERE%" (
    echo MSVC x64 tools were not found. Run from an x64 Visual Studio developer prompt.
    exit /b 1
)
set "SPT_VSROOT="
for /f "usebackq delims=" %%i in (`"%SPT_VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "SPT_VSROOT=%%i"
if not defined SPT_VSROOT (
    echo Install the Visual Studio C++ x64 build tools.
    exit /b 1
)
call "%SPT_VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul
exit /b %errorlevel%
