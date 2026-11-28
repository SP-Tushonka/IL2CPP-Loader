@echo off
setlocal
call "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 ( echo vcvars64 failed & exit /b 1 )
cd /d "%~dp0"
if not exist ..\build\arena mkdir ..\build\arena
cl /nologo /std:c++20 /O2 /EHsc /Fe:..\build\arena\arena-finish.exe /Fo:..\build\arena\ arena-finish.cpp
