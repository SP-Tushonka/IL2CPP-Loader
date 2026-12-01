@echo off
rem Builds the probe. With a Unity editor version it also builds the project the probe is loaded into.
rem Usage: tools\icallprobe\build.bat [6000.5.7f1]
setlocal
call "%~dp0..\msvc-env.bat"
if errorlevel 1 ( echo vcvars64 failed & exit /b 1 )
cd /d "%~dp0..\.."
if not exist build\forward.obj ( echo build.bat has to run first & exit /b 1 )
if not exist build\icallprobe mkdir build\icallprobe

cl /nologo /std:c++20 /O2 /EHsc /W3 /D_CRT_SECURE_NO_WARNINGS /LD /Fe:build\icallprobe\version.dll /Fo:build\icallprobe\ tools\icallprobe\probe.cpp dll\forwards.cpp dll\imports.cpp dll\services.cpp build\forward.obj build\version.res /link /OUT:build\icallprobe\version.dll
if errorlevel 1 exit /b 1
if "%~1"=="" exit /b 0

set PROJECT=build\icallprobe\project
if not exist %PROJECT%\Packages mkdir %PROJECT%\Packages
xcopy /e /y /i /q tools\icallprobe\unity\Assets %PROJECT%\Assets >nul
copy /y tools\icallprobe\unity\manifest.json %PROJECT%\Packages\manifest.json >nul
"%ProgramFiles%\Unity\Hub\Editor\%~1\Editor\Unity.exe" -batchmode -nographics -projectPath %PROJECT% -executeMethod BuildProbe.Build -logFile build\icallprobe\unity-build.log
if errorlevel 1 ( echo the Unity build failed, see build\icallprobe\unity-build.log & exit /b 1 )
echo built %PROJECT%\Builds
