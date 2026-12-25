# Build a portable local folder as an ordinary user. No installation or system changes.
[CmdletBinding()]
param([switch]$DebugBuild)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Push-Location (Join-Path $PSScriptRoot '..')
try {
    if (-not ((rustc -vV) -match '^host: x86_64-pc-windows-msvc$')) {
        throw 'Use x86_64-pc-windows-msvc on Windows with the Windows SDK and CMake.'
    }
    & python scripts/verify-package.py --preflight
    if ($LASTEXITCODE -ne 0) { throw 'Unexpected files in the staging folder.' }
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    if ($DebugBuild) {
        $profile = 'debug'
        & cargo build --locked -p pagalink-desktop -p pagalink-session
    } else {
        $profile = 'release'
        & python scripts/build-release.py
    }
    if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed.' }
    $root = Join-Path $PWD 'dist'
    $stage = Join-Path $root 'PagaLink-Windows-x64'
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item -LiteralPath "$target/$profile/pagalink-desktop.exe" -Destination (Join-Path $stage 'PagaLink.exe') -Force
    & python scripts/plugins.py "$target/$profile" $stage
    if ($LASTEXITCODE -ne 0) { throw 'Could not stage session plugins.' }
    & python scripts/notices.py (Join-Path $stage 'Resources')
    if ($LASTEXITCODE -ne 0) { throw 'Could not collect third-party notices.' }
    if (-not $DebugBuild) {
        & python scripts/verify-package.py --app-only
        if ($LASTEXITCODE -ne 0) { throw 'Application folder verification failed.' }
    }
    Write-Output $stage
} finally {
    Pop-Location
}
