# Embedded in the installed desktop. Paths are data, never interpolated into code.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$work = $env:PAGALINK_UPDATE_WORK
$parentId = [int]$env:PAGALINK_UPDATE_PARENT
if ([IO.Path]::GetFileName($work) -notmatch '^\.pagalink-update-[a-zA-Z0-9_-]+\.noindex$') { exit 10 }
$root = $env:PAGALINK_UPDATE_ROOT
if ($root -cnotin @('PagaLink-Windows-x64', 'PagaLink-Windows-arm64')) { exit 11 }
$target = [IO.Path]::Combine([IO.Path]::GetDirectoryName($work), $root)
$new = [IO.Path]::Combine($work, $root)
$old = [IO.Path]::Combine($work, 'previous')
$exe = [IO.Path]::Combine($target, 'PagaLink.exe')
$ready = [IO.Path]::Combine($work, 'ready')
$launched = [IO.Path]::Combine($work, 'launched')
if (!(Test-Path -LiteralPath $exe -PathType Leaf) -or !(Test-Path -LiteralPath $new -PathType Container) -or
    (Test-Path -LiteralPath $old)) { exit 12 }
try { $parent = [Diagnostics.Process]::GetProcessById($parentId) } catch { exit 13 }
try { [IO.File]::WriteAllText($ready, '') } catch { exit 14 }
if ([Console]::ReadLine() -ne 'install') { exit 0 }
if (!$parent.WaitForExit(60000)) { exit 1 }
Remove-Item Env:PAGALINK_UPDATE_WORK,Env:PAGALINK_UPDATE_PARENT,Env:PAGALINK_UPDATE_ROOT
try {
    [IO.Directory]::Move($target, $old)
    [IO.Directory]::Move($new, $target)
    $env:PAGALINK_UPDATE_LAUNCH = [IO.Path]::GetFileName($work)
    $child = Start-Process -FilePath $exe -WorkingDirectory $target -PassThru
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath $launched -PathType Leaf)) {
        if ($child.WaitForExit(100) -and !(Test-Path -LiteralPath $launched)) { throw 'Early exit' }
        if ($timer.Elapsed.TotalSeconds -gt 60) { exit 1 } # keep the backup, never kill the user app
    }
} catch {
    if (Test-Path -LiteralPath $old) {
        if (Test-Path -LiteralPath $target) { [IO.Directory]::Move($target, $new) }
        [IO.Directory]::Move($old, $target)
    }
    Remove-Item Env:PAGALINK_UPDATE_LAUNCH -ErrorAction SilentlyContinue
    $env:PAGALINK_ROLLED_BACK = '1'
    Start-Process -FilePath $exe -WorkingDirectory $target
    exit 1
}
Remove-Item -LiteralPath $old -Recurse -Force
Remove-Item -LiteralPath $ready,$launched
[IO.Directory]::Delete($work)
