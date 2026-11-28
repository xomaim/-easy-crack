@echo off
rem Builds bin\Decompiler.exe using ONLY the C# compiler that ships with Windows (.NET Framework 4.x).
setlocal
set "ROOT=%~dp0"
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo ERROR: The built-in C# compiler was not found.
  echo Expected: %WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
  echo It is part of the .NET Framework 4.x that is included with Windows 8, 10 and 11.
  exit /b 1
)
if not exist "%ROOT%bin" mkdir "%ROOT%bin"
"%CSC%" /nologo /target:exe /optimize+ /out:"%ROOT%bin\Decompiler.exe" ^
  /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll ^
  "%ROOT%src\*.cs"
if errorlevel 1 (
  echo BUILD FAILED.
  exit /b 1
)
echo Built "%ROOT%bin\Decompiler.exe"
exit /b 0
