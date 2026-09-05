@echo off
REM Copies the proxy and, when present, the v31 image built by metadec into a game dir.
setlocal
if "%~1"=="" ( echo usage: install.bat ^<game-dir^> & exit /b 2 )
set GAME=%~1
if not exist "%GAME%\EscapeFromTarkov.exe" ( echo not a game dir: %GAME% & exit /b 1 )

copy /y "%~dp0build\version.dll" "%GAME%\version.dll" >nul
echo installed version.dll into %GAME%

set META=%GAME%\EscapeFromTarkov_Data\il2cpp_data\Metadata
if exist "%~dp0build\global-metadata.v31.dat" (
    if not exist "%META%\global-metadata.dat.orig" copy /y "%META%\global-metadata.dat" "%META%\global-metadata.dat.orig" >nul
    copy /y "%~dp0build\global-metadata.v31.dat" "%META%\global-metadata.dat" >nul
    echo installed the v31 metadata image
)
