# JavaSecAtlas PowerShell Launcher
# Usage: .\launch.ps1 [gui|scan] [options...]
# Double-click launch.bat or run: powershell -ExecutionPolicy Bypass -File launch.ps1

$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $ProjectDir

$DefaultTarget = "examples\spring-vuln-demo"

function Write-Info  { Write-Host "[INFO] " -NoNewline -ForegroundColor Cyan; Write-Host $args }
function Write-OK    { Write-Host "[ OK ] " -NoNewline -ForegroundColor Green; Write-Host $args }
function Write-Warn  { Write-Host "[WARN] " -NoNewline -ForegroundColor Yellow; Write-Host $args }
function Write-Error { Write-Host "[ERROR] " -NoNewline -ForegroundColor Red; Write-Host $args }

function Show-Help {
    Write-Host @"

  JavaSecAtlas Launcher
  =====================

  Usage:
    .\launch.ps1                Launch GUI workbench with demo target
    .\launch.ps1 gui            Launch GUI workbench with demo target
    .\launch.ps1 scan           Run CLI scanner on demo target

  Custom target:
    .\launch.ps1 gui --target path\to\project
    .\launch.ps1 scan --target path\to\project
    .\launch.ps1 scan --target path\to\project --out reports --format all

  Full passthrough:
    .\launch.ps1 [gui|scan] [any javasecatlas options]

  Tip: Double-click launch.bat to start the GUI instantly from Explorer.

  Equivalent manual command:
    python -m javasecatlas gui --target examples\spring-vuln-demo

"@
    if ($Host.Name -match "ConsoleHost") { Read-Host "Press Enter to exit" }
    exit 0
}

# Parse top-level command
$Command = "gui"
$PassthroughArgs = @()
$i = 0
while ($i -lt $args.Count) {
    switch -Regex ($args[$i]) {
        "^(--help|-h|help)$" { Show-Help }
        "^(gui|scan)$" { $Command = $args[$i] }
        default { $PassthroughArgs += $args[$i] }
    }
    $i++
}

# Check Python
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Error "Python is not found in PATH. Please install Python 3.9+ and add it to PATH."
    Write-Error "https://www.python.org/downloads/"
    if ($Host.Name -match "ConsoleHost") { Read-Host "Press Enter to exit" }
    exit 1
}

# Check Python version >= 3.9
$pyVer = python --version 2>&1
if ($pyVer -notmatch "(\d+)\.(\d+)") {
    Write-Error "Cannot determine Python version."
    if ($Host.Name -match "ConsoleHost") { Read-Host "Press Enter to exit" }
    exit 1
}
$minor = [int]$Matches[2]
if ($minor -lt 9) {
    Write-Error "Python 3.9+ is required. Found: $pyVer"
    if ($Host.Name -match "ConsoleHost") { Read-Host "Press Enter to exit" }
    exit 1
}
Write-OK "Python $pyVer detected"

# Check if already installed (skip reinstalling if present)
$alreadyInstalled = $false
$pkgInfo = python -m pip show javasecatlas 2>$null
if ($LASTEXITCODE -eq 0 -and $pkgInfo) {
    $alreadyInstalled = $true
}

if (-not $alreadyInstalled) {
    Write-Info "First run — installing JavaSecAtlas (this may take a few seconds)..."
    $pipArgs = @("install", "-e", ".", "--no-build-isolation")
    & python -m pip @pipArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        # Fallback: retry with build isolation
        Write-Warn "Retrying with build isolation..."
        & python -m pip install -e . 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Failed to install JavaSecAtlas."
            if ($Host.Name -match "ConsoleHost") { Read-Host "Press Enter to exit" }
            exit 1
        }
    }
} else {
    Write-Info "JavaSecAtlas already installed, skipping install."
}

# Build default args if no target specified
if ($PassthroughArgs.Count -eq 0) {
    if ($Command -eq "gui") {
        $PassthroughArgs = @("--target", $DefaultTarget)
    } elseif ($Command -eq "scan") {
        $PassthroughArgs = @("--target", $DefaultTarget, "--out", "reports", "--format", "all")
    }
}

Write-Info "Starting: python -m javasecatlas $Command $($PassthroughArgs -join ' ')"
Write-Host ""

try {
    & python -m javasecatlas $Command @PassthroughArgs
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE) {
        Write-Error "JavaSecAtlas exited with code $LASTEXITCODE."
    }
} finally {
    Write-Info "Done."
    if ($Host.Name -match "ConsoleHost") { Read-Host "Press Enter to exit" }
}
