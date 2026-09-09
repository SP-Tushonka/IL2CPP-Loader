@echo off
setlocal
set VC=C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvars64.bat
call "%VC%" >nul 2>&1
if errorlevel 1 ( echo vcvars64 failed & exit /b 1 )

cd /d "%~dp0"
if not exist build mkdir build

cl /nologo /std:c++20 /O2 /EHsc /W3 /Fe:build\metadec.exe /Fo:build\ ^
   tools\metadec\main.cpp tools\metadec\solver.cpp src\metacrypto.cpp src\gareg.cpp src\v31.cpp
if errorlevel 1 exit /b 1

ml64 /nologo /c /Fo build\forward.obj dll\forward.asm
if errorlevel 1 exit /b 1

rc /nologo /fo build\version.res dll\version.rc
if errorlevel 1 exit /b 1

cl /nologo /std:c++20 /O2 /EHsc /W3 /LD /Fe:build\version.dll /Fo:build\ ^
   dll\proxy.cpp build\forward.obj build\version.res /link /OUT:build\version.dll
if errorlevel 1 exit /b 1

copy /y tools\hdiffz\hdiffz.exe build\ >nul

dotnet build tools\gatereport\gatereport.csproj -c Release --nologo -v q
if errorlevel 1 exit /b 1

echo built build\metadec.exe, build\version.dll and build\gatereport\gatereport.exe
