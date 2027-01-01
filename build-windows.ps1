<#
.SYNOPSIS
  Builds the Posture Auditor Windows installers (.msi and .exe) from source.
.EXAMPLE
  .\build-windows.ps1                 # everything
  .\build-windows.ps1 -Bundle msi     # only the MSI
  .\build-windows.ps1 -SkipBackend    # reuse the already staged appsec-backend sidecar
#>
[CmdletBinding()]
param(
  [ValidateSet("all", "msi", "nsis")] [string]$Bundle = "all",
  [switch]$SkipBackend,
  [switch]$SkipFrontend
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Step([string]$Message) { Write-Host "`n==> $Message" -ForegroundColor Cyan }
function Need([string]$Cmd, [string]$Hint) {
  if (-not (Get-Command $Cmd -ErrorAction SilentlyContinue)) { throw "'$Cmd' was not found. $Hint" }
}
function Run([string]$Exe, [string[]]$ArgList) {
  & $Exe @ArgList
  if ($LASTEXITCODE -ne 0) { throw "Command failed ($LASTEXITCODE): $Exe $($ArgList -join ' ')" }
}

Step "Checking prerequisites"
Need python "Install Python 3.10+ from python.org (tick 'Add python.exe to PATH')."
Need node   "Install Node.js 20 LTS from nodejs.org."
Need npm    "Install Node.js 20 LTS from nodejs.org."
Need cargo  "Install Rust (MSVC toolchain) from https://rustup.rs and the 'Desktop development with C++' Visual Studio Build Tools."
& python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)"
if ($LASTEXITCODE -ne 0) { throw "Python 3.10 or newer is required." }

# 1. Python sidecar -> backend\dist\appsec-backend.exe -> src-tauri\binaries\appsec-backend-<triple>.exe
if (-not $SkipBackend) {
  Step "1/4 Compiling the Python sidecar (PyInstaller)"
  $venv = Join-Path $PSScriptRoot "backend\.venv-build"
  if (-not (Test-Path $venv)) { Run python @("-m", "venv", $venv) }
  $py = Join-Path $venv "Scripts\python.exe"
  Run $py @("-m", "pip", "install", "--quiet", "--upgrade", "pip")
  Run $py @("-m", "pip", "install", "--quiet", "-r", "backend\requirements.txt", "pyinstaller")
  Push-Location backend
  try { Run $py @("build_backend.py", "--smoke") } finally { Pop-Location }
}
if (-not (Get-ChildItem "src-tauri\binaries\appsec-backend-*.exe" -ErrorAction SilentlyContinue)) {
  throw "Sidecar not staged in src-tauri\binaries. Run without -SkipBackend."
}

# 2. Next.js static export -> frontend\out
if (-not $SkipFrontend) {
  Step "2/4 Exporting the Next.js frontend (static HTML/CSS/JS)"
  Push-Location frontend
  try {
    if (Test-Path "package-lock.json") { Run npm @("ci") } else { Run npm @("install") }
    Run npm @("run", "build")
  } finally { Pop-Location }
}
if (-not (Test-Path "frontend\out\index.html")) { throw "frontend\out\index.html is missing. The static export failed." }

# 3. Tauri CLI
Step "3/4 Installing the Tauri CLI"
Run npm @("install")

# 4. Installers
Step "4/4 Building the Windows installers (first run downloads WiX/NSIS and compiles Rust: several minutes)"
$tauriArgs = @("run", "tauri", "--", "build")
if ($Bundle -ne "all") { $tauriArgs += @("--bundles", $Bundle) }
Run npm $tauriArgs

# Collect
$bundleDir = Join-Path $PSScriptRoot "src-tauri\target\release\bundle"
$release = Join-Path $PSScriptRoot "release"
New-Item -ItemType Directory -Force -Path $release | Out-Null
$found = @(
  Get-ChildItem (Join-Path $bundleDir "msi")  -Filter *.msi -ErrorAction SilentlyContinue
  Get-ChildItem (Join-Path $bundleDir "nsis") -Filter *.exe -ErrorAction SilentlyContinue
)
if ($found.Count -eq 0) { throw "No installers found under $bundleDir" }
if ($Bundle -ne "msi" -and -not ($found.Name -like "*_x64-setup.exe")) { throw "The NSIS setup .exe was not produced." }
$found | ForEach-Object { Copy-Item $_.FullName $release -Force }

Write-Host "`nDone. Installers copied to $release" -ForegroundColor Green
Get-ChildItem $release | ForEach-Object { Write-Host ("  {0}  ({1:N1} MB)" -f $_.Name, ($_.Length / 1MB)) }
