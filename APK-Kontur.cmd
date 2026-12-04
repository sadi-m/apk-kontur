@echo off
setlocal
set "APK_PYTHON=%~dp0runtime\python.exe"
if exist "%APK_PYTHON%" goto launch
set "APK_PYTHON=%ProgramFiles%\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1201-1055-0_26.1201.1055.0_x64__3k8sg7r9htsxt\dependencies\python\python.exe"
if exist "%APK_PYTHON%" goto launch
for /d %%R in ("%ProgramFiles%\WindowsApps\OpenAI.CodexPrimaryRuntime.v*") do if exist "%%~fR\dependencies\python\python.exe" (
    set "APK_PYTHON=%%~fR\dependencies\python\python.exe"
    goto launch
)
for /d %%R in ("%LocalAppData%\Programs\Python\Python3*" "%ProgramFiles%\Python3*") do if exist "%%~fR\python.exe" (
    set "APK_PYTHON=%%~fR\python.exe"
    goto launch
)
for %%L in ("%SystemRoot%\py.exe" "%LocalAppData%\Programs\Python\Launcher\py.exe") do if exist "%%~fL" (
    "%%~fL" -3 -I -S "%~dp0apk_kontur.py"
    if errorlevel 1 pause
    exit /b
)
echo Install Python 3 for Windows and run APK-Kontur.cmd again.
pause
exit /b 1
:launch
"%APK_PYTHON%" -I -S -B "%~dp0apk_kontur.py"
if errorlevel 1 pause
