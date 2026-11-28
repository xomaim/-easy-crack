@echo off
rem NetDecompiler launcher.
rem   Decompiler.bat                       -> opens the GUI
rem   Decompiler.bat MyApp.exe [-o dir] [--il] -> command line
setlocal
set "ROOT=%~dp0"
if not exist "%ROOT%output" mkdir "%ROOT%output"

rem Rebuild if the exe is missing or any source file is newer than it.
set "NEEDBUILD="
if not exist "%ROOT%bin\Decompiler.exe" set "NEEDBUILD=1"
if not defined NEEDBUILD (
  for /f %%F in ('powershell -NoProfile -Command "$e=(Get-Item '%ROOT%bin\Decompiler.exe').LastWriteTime; @(Get-ChildItem '%ROOT%src\*.cs' | Where-Object { $_.LastWriteTime -gt $e }).Count"') do if not "%%F"=="0" set "NEEDBUILD=1"
)
if defined NEEDBUILD (
  echo Compiling NetDecompiler with the built-in Windows C# compiler...
  call "%ROOT%build.bat" || (pause & exit /b 1)
)

if "%~1"=="" (
  start "" "%ROOT%bin\Decompiler.exe"
  exit /b 0
)
"%ROOT%bin\Decompiler.exe" %*
exit /b %errorlevel%
