# Embedded by the signed service. Never invoke a script from a user-writable folder.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$name = 'PagaLinkNetwork'
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PagaLinkNetwork'
$exe = Join-Path $dir 'pagalink-network-service.exe'
$bin = '"' + $exe + '" serve'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$files = @('pagalink-network-service.exe','client.json','wintun.dll','Wintun-LICENSE.txt')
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
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $hash) { throw 'Unexpected file digest' }
}
Assert-SafePath $dir
foreach ($file in $files) { Assert-SafePath (Join-Path $dir $file) }
if ($env:PAGALINK_ACTION -eq 'remove') {
    Stop-PagaLinkNetwork
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
        & $sc delete $name
        if ($LASTEXITCODE) { throw 'Cannot delete service' }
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
$client = Join-Path (Split-Path -Parent $env:PAGALINK_SOURCE) 'PagaLink.exe'
Assert-SafePath $client
$publisher = Require-Signature $client
$pin = (Get-FileHash -LiteralPath $client -Algorithm SHA256).Hash.ToLowerInvariant()
[void][IO.Directory]::CreateDirectory($dir)
$stage = Join-Path $dir ([Guid]::NewGuid().ToString())
[void][IO.Directory]::CreateDirectory($stage)
try {
    $service = Join-Path $stage 'pagalink-network-service.exe'
    [IO.File]::Copy($env:PAGALINK_SOURCE,$service)
    if ((Require-Signature $service) -ne $publisher) { throw 'Different service publisher' }
    $zip = Join-Path $stage 'wintun.zip'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip -TimeoutSec 60
    Require-Hash $zip '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
    Expand-Archive -LiteralPath $zip -DestinationPath $stage
    $dll = Join-Path $stage "wintun\bin\$env:PAGALINK_ARCH\wintun.dll"
    $hashes = @{
        amd64='e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
        arm64='f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80'
    }
    Require-Hash $dll $hashes[$env:PAGALINK_ARCH]
    [void](Require-Signature $dll)
    Require-Hash $client $pin
    if ((Require-Signature $client) -ne $publisher) { throw 'Client changed during install' }
    [IO.File]::Copy($dll,(Join-Path $stage 'wintun.dll'))
    [IO.File]::Copy((Join-Path $stage 'wintun\LICENSE.txt'),(Join-Path $stage 'Wintun-LICENSE.txt'))
    $json = @{path=$client;sha256=$pin} | ConvertTo-Json -Compress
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
        & $sc failure $name reset= 86400 actions= restart/5000/restart/15000/restart/60000
        if ($LASTEXITCODE) { throw 'Cannot configure recovery' }
        & $sc failureflag $name 1
        if ($LASTEXITCODE) { throw 'Cannot enable recovery on service errors' }
        Start-Service -Name $name
    } catch {
        Stop-PagaLinkNetwork
        if (!$previous -and (Get-Service -Name $name -ErrorAction SilentlyContinue)) {
            & $sc delete $name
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
