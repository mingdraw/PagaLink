# Build a portable local folder as an ordinary user. No installation or system changes.
[CmdletBinding()]
param([switch]$DebugBuild)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Push-Location (Join-Path $PSScriptRoot '..')
try {
    if (-not ((rustc -vV) -match '^host: (x86_64|aarch64)-pc-windows-msvc$')) {
        throw 'Use native x64 or ARM64 Rust MSVC with the Windows SDK and CMake.'
    }
    $folder = & python scripts/targets.py
    if ($LASTEXITCODE -ne 0) { throw 'Unsupported Windows architecture.' }
    & python scripts/verify-package.py --preflight
    if ($LASTEXITCODE -ne 0) { throw 'Unexpected files in the staging folder.' }
    if ($DebugBuild) {
        $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
        $binaries = Join-Path $target 'debug'
        & cargo build --locked -p pagalink-desktop -p pagalink-session
        if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed.' }
        & cargo build --locked -p pagalink-network-service
    } else {
        $binaries = & python scripts/targets.py --release-dir
        if ($LASTEXITCODE -ne 0) { throw 'Cannot determine the Windows release directory.' }
        & python scripts/build-release.py
    }
    if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed.' }
    $root = Join-Path $PWD 'dist'
    $stage = Join-Path $root $folder
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item -LiteralPath (Join-Path $binaries 'pagalink-desktop.exe') -Destination (Join-Path $stage 'PagaLink.exe') -Force
    $helper = Join-Path $binaries 'pagalink-network-service.exe'
    $reusedHelper = $false
    if ($env:PAGALINK_COMPONENTS) {
        $cached = Join-Path $env:PAGALINK_COMPONENTS 'pagalink-network-service.exe'
        if (Test-Path -LiteralPath $cached -PathType Leaf) {
            $helper = $cached
            $reusedHelper = $true
        }
    }
    Copy-Item -LiteralPath $helper -Destination $stage -Force
    if ($env:PAGALINK_WINDOWS_SIGNER) {
        $thumbprint = $env:PAGALINK_WINDOWS_SIGNER
        if ($thumbprint -notmatch '^[0-9a-fA-F]{40}$') { throw 'Bad signing certificate thumbprint.' }
        $certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumbprint"
        foreach ($name in @('PagaLink.exe','pagalink-network-service.exe')) {
            $path = Join-Path $stage $name
            if ($reusedHelper -and $name -eq 'pagalink-network-service.exe') {
                # Keep the exact bytes referenced by the previous release.
                $result = Get-AuthenticodeSignature -LiteralPath $path
            } else {
                $result = Set-AuthenticodeSignature -LiteralPath $path -Certificate $certificate -HashAlgorithm SHA256
            }
            if ($result.Status -ne 'Valid' -or $result.SignerCertificate.Thumbprint -ne $thumbprint) {
                throw 'Invalid Authenticode signature.'
            }
        }
    } else {
        Write-Output 'No Authenticode certificate. Network installation requires the official release attestation.'
    }
    & python scripts/plugins.py $binaries $stage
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
