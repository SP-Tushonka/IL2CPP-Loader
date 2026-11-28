@echo off
setlocal
call "%~dp0..\msvc-env.bat"
if errorlevel 1 ( echo vcvars64 failed & exit /b 1 )
cd /d "%~dp0..\.."
if not exist build mkdir build
cl /nologo /std:c++20 /O2 /EHsc /W3 /Fe:build\gadec.exe /Fo:build\ tools\gadec\gadec.cpp
if errorlevel 1 exit /b 1
echo built build\gadec.exe
