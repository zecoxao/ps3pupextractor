@echo off
REM Build the GUI (self-contained) on Windows. Requires the .NET 10 SDK.
REM Optionally builds the native CLI if a C compiler is on PATH.
setlocal
cd /d "%~dp0"

set RID=%1
if "%RID%"=="" set RID=win-x64

echo ==^> GUI (dotnet publish, %RID%)
dotnet publish ps3pupextractor.csproj -c Release -r %RID% --self-contained true ^
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true ^
  -o publish\%RID%
if errorlevel 1 exit /b 1

where gcc >nul 2>nul && (
  echo ==^> CLI (gcc)
  gcc -O2 -w -o cli\ps3pupextractor.exe cli\ps3pupextractor.c
)

echo.
echo GUI  -^> publish\%RID%\ps3pupextractor.exe
endlocal
