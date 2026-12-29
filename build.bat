@echo off
setlocal
call "%~dp0tools\msvc-env.bat"
if errorlevel 1 ( echo vcvars64 failed & exit /b 1 )

cd /d "%~dp0"
if not exist build mkdir build

cl /nologo /std:c++20 /O2 /EHsc /W3 /Fe:build\metadec.exe /Fo:build\ ^
   tools\metadec\main.cpp tools\metadec\packed_decode.cpp src\packed.cpp src\v107.cpp
if errorlevel 1 exit /b 1

cl /nologo /std:c++20 /O2 /EHsc /W3 /Fe:build\gadec.exe /Fo:build\ tools\gadec\gadec.cpp
if errorlevel 1 exit /b 1

cl /nologo /std:c++20 /O2 /EHsc /W3 /Fe:build\sitescan.exe /Fo:build\ tools\sitescan\sitescan.cpp
if errorlevel 1 exit /b 1

ml64 /nologo /c /Fo build\forward.obj dll\forward.asm
if errorlevel 1 exit /b 1

rc /nologo /fo build\version.res dll\version.rc
if errorlevel 1 exit /b 1

cl /nologo /std:c++20 /O2 /EHsc /W3 /LD /Fe:build\version.dll /Fo:build\ ^
   dll\proxy.cpp dll\runtime.cpp dll\forwards.cpp dll\imports.cpp dll\services.cpp ^
   dll\metadata.cpp dll\bridge.cpp dll\resolver.cpp dll\icalls.cpp dll\diagnostics.cpp ^
   src\packed.cpp src\exports.cpp src\guards.cpp build\forward.obj build\version.res ^
   /link /OUT:build\version.dll
if errorlevel 1 exit /b 1

if exist tools\hdiffz\hdiffz.exe (
    copy /y tools\hdiffz\hdiffz.exe build\ >nul
    if errorlevel 1 exit /b 1
) else (
    echo hdiffz.exe is optional and missing; metadec -d requires --hdiffz or a copy beside metadec.exe.
)

cl /nologo /std:c++20 /O2 /EHsc /W3 /Fe:build\gafinish.exe /Fo:build\ tools\gafinish\gafinish.cpp src\gareg.cpp src\packed.cpp tools\metadec\packed_decode.cpp
if errorlevel 1 exit /b 1

dotnet build tools\idanames\idanames.csproj -c Release --nologo -v q
if errorlevel 1 exit /b 1

dotnet build tools\inlinecheck\inlinecheck.csproj -c Release --nologo -v q
if errorlevel 1 exit /b 1

dotnet build tools\icallreach\icallreach.csproj -c Release --nologo -v q
if errorlevel 1 exit /b 1

echo built metadec, gadec, gafinish, sitescan, version.dll, idanames, inlinecheck and icallreach in build\
