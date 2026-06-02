@echo off
setlocal enabledelayedexpansion

:: Get the script's own directory (handles spaces in paths)
set "PROJECT_DIR=%~dp0"
cd /d "%PROJECT_DIR%"

:: Default: GUI mode with demo target
set "CMD=gui"
set "TARGET=examples\spring-vuln-demo"
set "ARGS="

:: Parse arguments
:parse
if "%~1"=="" goto check_python
if /i "%~1"=="help" goto show_help
if /i "%~1"=="--help" goto show_help
if /i "%~1"=="-h" goto show_help
if /i "%~1"=="gui" (
    set "CMD=gui"
    shift
    goto parse
)
if /i "%~1"=="scan" (
    set "CMD=scan"
    shift
    goto parse
)
:: Collect remaining args
if defined ARGS (
    set "ARGS=!ARGS! %~1"
) else (
    set "ARGS=%~1"
)
shift
goto parse

:check_python
:: Check Python availability
where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not found in PATH. Please install Python 3.9+ and add it to PATH.
    echo         https://www.python.org/downloads/
    pause
    exit /b 1
)

:: Verify Python version >= 3.9
for /f "tokens=2 delims= " %%v in ('python --version 2^>^&1') do set "PYVER=%%v"
for /f "tokens=2 delims=." %%a in ("%PYVER%") do set "PYMINOR=%%a"
if %PYMINOR% LSS 9 (
    echo [ERROR] Python 3.9+ is required. Found: %PYVER%
    pause
    exit /b 1
)

:: Check if already installed (skip reinstalling if present)
python -m pip show javasecatlas >nul 2>&1
if errorlevel 1 (
    echo [INFO] First run — installing JavaSecAtlas (this may take a few seconds^)...
    python -m pip install -e .
    if errorlevel 1 (
        echo [ERROR] Failed to install JavaSecAtlas.
        pause
        exit /b 1
    )
) else (
    echo [INFO] JavaSecAtlas already installed, skipping install.
)

:: Build final command
set "FINAL_CMD=python -m javasecatlas %CMD%"
if defined ARGS (
    set "FINAL_CMD=python -m javasecatlas %CMD% !ARGS!"
) else (
    if "%CMD%"=="gui" (
        set "FINAL_CMD=python -m javasecatlas gui --target %TARGET%"
    )
    if "%CMD%"=="scan" (
        set "FINAL_CMD=python -m javasecatlas scan --target %TARGET% --out reports --format all"
    )
)

echo [INFO] Starting: !FINAL_CMD!
echo.
!FINAL_CMD!
if errorlevel 1 (
    echo.
    echo [ERROR] JavaSecAtlas exited with an error.
)
pause
exit /b 0

:show_help
echo.
echo  JavaSecAtlas Launcher
echo  =====================
echo.
echo  Usage:
echo    launch.bat              Launch GUI workbench with demo target
echo    launch.bat gui          Launch GUI workbench with demo target
echo    launch.bat scan         Run CLI scanner on demo target
echo.
echo  Custom target:
echo    launch.bat gui --target path\to\project
echo    launch.bat scan --target path\to\project
echo    launch.bat scan --target path\to\project --out reports --format all
echo.
echo  Full passthrough:
echo    launch.bat [gui^|scan] [any javasecatlas options]
echo.
echo  Tip: Double-click launch.bat to start the GUI instantly.
echo.
echo  Equivalent manual command:
echo    python -m javasecatlas gui --target examples\spring-vuln-demo
echo.
pause
exit /b 0
