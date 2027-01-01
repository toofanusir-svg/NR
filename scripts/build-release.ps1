param(
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$Cargo = "$env:USERPROFILE\.cargo\bin\cargo.exe"
if (-not (Test-Path $Cargo)) { $Cargo = "cargo" }

$Root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Version)) {
    $CargoToml = Get-Content (Join-Path $Root "Cargo.toml") -Raw
    if ($CargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
        $Version = $matches[1]
    } else {
        $Version = "0.2.0"
    }
}
Push-Location $Root

# Auto-load Visual Studio 2022 BuildTools environment if link.exe is not in PATH
if (-not (Get-Command link.exe -ErrorAction SilentlyContinue)) {
    $VcVars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    if (Test-Path $VcVars) {
        Write-Host "[0/4] Loading MSVC BuildTools environment (vcvars64.bat)..."
        $envLines = cmd.exe /c "`"$VcVars`" >nul && set"
        foreach ($line in $envLines) {
            if ($line -match '^([^=]+)=(.*)$') {
                [System.Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process')
            }
        }
    }
}

Write-Host "[1/4] Building Rust workspace (release)..."
& $Cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed with exit code $LASTEXITCODE" }

$BinDir = Join-Path $Root "target\release"
$DistDir = Join-Path $Root "dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

$InstallerStub = Join-Path $BinDir "nr-installer.exe"
$ClientFiles = @(
    (Join-Path $BinDir "nr-service.exe"),
    (Join-Path $BinDir "nr-agent.exe"),
    (Join-Path $BinDir "nr-client.exe")
)

Write-Host "[2/4] Packing NR-User-Setup-$Version.exe & NR-User-Portable-$Version.exe ..."
& $InstallerStub --pack $InstallerStub (Join-Path $DistDir "NR-User-Setup-$Version.exe") user @ClientFiles
Copy-Item -Force (Join-Path $BinDir "nr-client.exe") (Join-Path $DistDir "NR-User-Portable-$Version.exe")

Write-Host "[3/4] Packing NR-Admin-Setup-$Version.exe & NR-Admin-Portable-$Version.exe ..."
& $InstallerStub --pack $InstallerStub (Join-Path $DistDir "NR-Admin-Setup-$Version.exe") admin @ClientFiles
Copy-Item -Force (Join-Path $BinDir "nr-client.exe") (Join-Path $DistDir "NR-Admin-Portable-$Version.exe")
if (Test-Path (Join-Path $BinDir "nr-cli.exe")) {
    Copy-Item -Force (Join-Path $BinDir "nr-cli.exe") (Join-Path $DistDir "nr-cli-$Version.exe")
}

Write-Host "[4/4] Generating SHA256SUMS.txt ..."
$Sums = Get-ChildItem $DistDir -Filter "*.exe" | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
    "$h  $($_.Name)"
}
$Sums | Set-Content -Encoding UTF8 (Join-Path $DistDir "SHA256SUMS.txt")

Write-Host "Done! Artifacts in $DistDir :"
Get-ChildItem $DistDir | Select-Object Name, Length
Pop-Location
