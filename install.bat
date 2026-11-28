@echo off
REM Copies the proxy and, when present, the metadata image built by metadec into a game dir.
setlocal
if "%~1"=="" ( echo usage: install.bat ^<game-dir^> & exit /b 2 )
set GAME=%~1
if not exist "%GAME%\EscapeFromTarkov.exe" ( echo not a game dir: %GAME% & exit /b 1 )

copy /y "%~dp0build\version.dll" "%GAME%\version.dll" >nul
echo installed version.dll into %GAME%

REM 1.3.5 ships GameAssembly's code enciphered, so the plaintext image gadec made goes in instead and
REM the proxy turns UnityPlayer's decipher pass off. The shipped file is kept as .orig.
if exist "%~dp0build\GameAssembly.decrypted.dll" (
    if not exist "%GAME%\GameAssembly.dll.orig" copy /y "%GAME%\GameAssembly.dll" "%GAME%\GameAssembly.dll.orig" >nul
    copy /y "%~dp0build\GameAssembly.decrypted.dll" "%GAME%\GameAssembly.dll" >nul
    echo installed the decrypted GameAssembly
)

set META=%GAME%\EscapeFromTarkov_Data\il2cpp_data\Metadata

REM One stock v107 image replaces the packed file. The proxy stops the client decoding it, moves its
REM section table to where the client reads it, and leaves the typeDefinition field order canonical,
REM so the client and Cpp2IL read the same file. The packed file is kept as .orig.
if exist "%~dp0build\global-metadata.unpacked.dat" (
    if not exist "%META%\global-metadata.dat.orig" copy /y "%META%\global-metadata.dat" "%META%\global-metadata.dat.orig" >nul
    copy /y "%~dp0build\global-metadata.unpacked.dat" "%META%\global-metadata.dat" >nul
    echo installed the stock v107 image as the metadata
)
if exist "%META%\global-metadata.unpacked.dat" (
    del /q "%META%\global-metadata.unpacked.dat"
    echo removed the sidecar, one image serves both now
)

REM The proxy refuses any build but the one its kClient constants name, so print this client's pair.
for /f "tokens=1,2" %%a in ('powershell -NoProfile -Command ^
    "$s=[IO.File]::OpenRead('%GAME%\GameAssembly.dll');$b=New-Object byte[] 1024;[void]$s.Read($b,0,1024);$s.Close();" ^
    "$nt=[BitConverter]::ToInt32($b,0x3c);'{0:X8} {1:X8}' -f [BitConverter]::ToUInt32($b,$nt+8),[BitConverter]::ToUInt32($b,$nt+0x50)"') do (
    echo client build: timestamp %%a image %%b
)
