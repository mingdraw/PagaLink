# Embedded by the verified service. No scripts or arguments from the package directory.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$name = 'PagaLinkNetwork'
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PagaLinkNetwork'
$exe = Join-Path $dir 'pagalink-network-service.exe'
$bin = '"' + $exe + '" serve'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$files = @('pagalink-network-service.exe','client.json','wintun.dll','Wintun-LICENSE.txt')
function New-ServiceControlStartInfo([string]$arguments) {
    # sc.exe is a separate console process. Only pass the fixed commands below.
    $start = [Diagnostics.ProcessStartInfo]::new($sc, $arguments)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    return $start
}
function Invoke-ServiceControl([string]$arguments) {
    $process = [Diagnostics.Process]::Start((New-ServiceControlStartInfo $arguments))
    try {
        $process.WaitForExit()
        return $process.ExitCode
    } finally {
        $process.Dispose()
    }
}
function Assert-SafePath([string]$path) {
    if (Test-Path -LiteralPath $path) {
        $item = Get-Item -LiteralPath $path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point' }
    }
}
function Stop-PagaLinkNetwork {
    $existing = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($existing) {
        $old = Get-ItemPropertyValue -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name ImagePath
        if ($old -ne $bin) { throw 'Service path mismatch' }
        Stop-Service -Name $name -ErrorAction Stop
    }
}
function Require-Signature([string]$path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    if ($sig.Status -ne 'Valid') { throw 'Invalid file signature' }
    return $sig.SignerCertificate.Thumbprint
}
function Require-Hash([string]$path,[string]$hash) {
    if ($hash -notmatch '^[a-fA-F0-9]{64}$' -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $hash) {
        throw 'Unexpected file digest'
    }
}
function Test-InstalledDriver([string]$dll,[string]$license,[string]$hash,[string]$licenseHash) {
    try {
        Require-Hash $dll $hash
        Require-Hash $license $licenseHash
        [void](Require-Signature $dll)
        return $true
    } catch {
        return $false
    }
}
function Assert-AppPair([string]$client,[string]$service,[string]$proof,[hashtable]$expected) {
    # The elevated Rust helper always supplies its own verified digests. Recheck
    # the staged bytes before registration, including the proof for later IPC.
    Require-Hash $client $expected.client
    Require-Hash $service $expected.service
    if ($expected.proof) {
        Require-Hash $proof $expected.proof
        foreach ($file in $client,$service) {
            if ((Get-AuthenticodeSignature -LiteralPath $file).Status -ne 'NotSigned') {
                throw 'Unexpected Authenticode status'
            }
        }
    } elseif ((Require-Signature $service) -ne (Require-Signature $client)) {
        throw 'Different service publisher'
    }
}
Assert-SafePath $dir
foreach ($file in $files) { Assert-SafePath (Join-Path $dir $file) }
if ($env:PAGALINK_ACTION -eq 'remove') {
    Stop-PagaLinkNetwork
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
        if (Invoke-ServiceControl "delete $name") { throw 'Cannot delete service' }
    }
    foreach ($file in $files) {
        $target = Join-Path $dir $file
        if (Test-Path -LiteralPath $target -PathType Leaf) { Remove-Item -LiteralPath $target -Force }
    }
    if ((Test-Path -LiteralPath $dir) -and !(Get-ChildItem -LiteralPath $dir -Force)) {
        [IO.Directory]::Delete($dir)
    }
    exit 0
}
if ($env:PAGALINK_ACTION -ne 'install') { throw 'Unsupported service operation' }
$expected = @{
    client=$env:PAGALINK_CLIENT_SHA256
    service=$env:PAGALINK_SERVICE_SHA256
    proof=$env:PAGALINK_PROOF_SHA256
}
$client = Join-Path (Split-Path -Parent $env:PAGALINK_SOURCE) 'PagaLink.exe'
Assert-SafePath $client
Assert-SafePath $env:PAGALINK_SOURCE
[void][IO.Directory]::CreateDirectory($dir)
$stage = Join-Path $dir ([Guid]::NewGuid().ToString())
[void][IO.Directory]::CreateDirectory($stage)
try {
    $service = Join-Path $stage 'pagalink-network-service.exe'
    [IO.File]::Copy($env:PAGALINK_SOURCE,$service)
    $proof = Join-Path $stage 'network-release.json'
    if ($expected.proof) {
        $source = Join-Path (Split-Path -Parent $client) 'Resources\packaging\assets\network-release.json'
        Assert-SafePath $source
        [IO.File]::Copy($source,$proof)
    }
    Assert-AppPair $client $service $proof $expected
    $hashes = @{
        amd64='e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
        arm64='f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80'
    }
    $licenseHash = '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'
    $dll = Join-Path $dir 'wintun.dll'
    $license = Join-Path $dir 'Wintun-LICENSE.txt'
    if (!(Test-InstalledDriver $dll $license $hashes[$env:PAGALINK_ARCH] $licenseHash)) {
        $zip = Join-Path $stage 'wintun.zip'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip -TimeoutSec 60
        Require-Hash $zip '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
        Expand-Archive -LiteralPath $zip -DestinationPath $stage
        $dll = Join-Path $stage "wintun\bin\$env:PAGALINK_ARCH\wintun.dll"
        $license = Join-Path $stage 'wintun\LICENSE.txt'
    }
    [IO.File]::Copy($dll,(Join-Path $stage 'wintun.dll'))
    [IO.File]::Copy($license,(Join-Path $stage 'Wintun-LICENSE.txt'))
    Require-Hash (Join-Path $stage 'wintun.dll') $hashes[$env:PAGALINK_ARCH]
    Require-Hash (Join-Path $stage 'Wintun-LICENSE.txt') $licenseHash
    [void](Require-Signature (Join-Path $stage 'wintun.dll'))
    Assert-AppPair $client $service $proof $expected
    $record = @{path=$client;sha256=$expected.client}
    if ($expected.proof) { $record.release = [IO.File]::ReadAllText($proof) }
    $json = $record | ConvertTo-Json -Compress
    [IO.File]::WriteAllText((Join-Path $stage 'client.json'),$json,[Text.UTF8Encoding]::new($false))
    $previous = Get-Service -Name $name -ErrorAction SilentlyContinue
    $running = $previous -and $previous.Status -eq 'Running'
    $backup = Join-Path $stage 'backup'
    [void][IO.Directory]::CreateDirectory($backup)
    foreach ($file in $files) {
        $old = Join-Path $dir $file
        if (Test-Path -LiteralPath $old -PathType Leaf) { [IO.File]::Copy($old,(Join-Path $backup $file)) }
    }
    Stop-PagaLinkNetwork
    try {
        foreach ($file in $files) {
            Move-Item -LiteralPath (Join-Path $stage $file) -Destination (Join-Path $dir $file) -Force
        }
        if (!$previous) {
            New-Service -Name $name -BinaryPathName $bin -DisplayName 'PagaLink Network' -StartupType Automatic
        }
        if (Invoke-ServiceControl "failure $name reset= 86400 actions= restart/5000/restart/15000/restart/60000") {
            throw 'Cannot configure recovery'
        }
        if (Invoke-ServiceControl "failureflag $name 1") { throw 'Cannot enable recovery on service errors' }
        Start-Service -Name $name
    } catch {
        Stop-PagaLinkNetwork
        if (!$previous -and (Get-Service -Name $name -ErrorAction SilentlyContinue)) {
            [void](Invoke-ServiceControl "delete $name")
        }
        foreach ($file in $files) {
            $old = Join-Path $backup $file
            $target = Join-Path $dir $file
            if (Test-Path -LiteralPath $old -PathType Leaf) { [IO.File]::Copy($old,$target,$true) }
            elseif (Test-Path -LiteralPath $target -PathType Leaf) { Remove-Item -LiteralPath $target -Force }
        }
        if ($running) { Start-Service -Name $name }
        throw
    }
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
