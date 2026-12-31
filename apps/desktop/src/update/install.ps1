# Embedded in the installed desktop. Paths are data, never interpolated into code.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$work = $env:PAGALINK_UPDATE_WORK
$parentId = [int]$env:PAGALINK_UPDATE_PARENT
$workName = [IO.Path]::GetFileName($work)
if ($workName -cnotmatch '^\.pagalink-update-[a-zA-Z0-9_-]{6,64}\.noindex$') { exit 10 }
$root = $env:PAGALINK_UPDATE_ROOT
if ($root -cnotin @('PagaLink-Windows-x64', 'PagaLink-Windows-arm64')) { exit 11 }
# The installed folder can be renamed. Only accept a single literal sibling name.
$name = $env:PAGALINK_UPDATE_NAME
if ([string]::IsNullOrEmpty($name) -or $name -eq $workName -or
    $name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or
    $name -match '[\\/:]|[. ]$|^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM\d|LPT\d) *(\.|$)') { exit 11 }
$target = [IO.Path]::Combine([IO.Path]::GetDirectoryName($work), $name)
$new = [IO.Path]::Combine($work, $root)
$old = [IO.Path]::Combine($work, 'previous')
$exe = [IO.Path]::Combine($target, 'PagaLink.exe')
$candidate = [IO.Path]::Combine($new, 'PagaLink.exe')
$ready = [IO.Path]::Combine($work, 'ready')
$launched = [IO.Path]::Combine($work, 'launched')
function Test-UpdateLayout {
    if (![IO.File]::Exists($exe) -or ![IO.File]::Exists($candidate) -or
        (Test-Path -LiteralPath $old)) { return $false }
    foreach ($path in @($work, $target, $new, $exe, $candidate)) {
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { return $false }
    }
    return $true
}
if (!(Test-UpdateLayout)) { exit 12 }
try { $parent = [Diagnostics.Process]::GetProcessById($parentId) } catch { exit 13 }
try { [IO.File]::WriteAllText($ready, '') } catch { exit 14 }
if ([Console]::ReadLine() -ne 'install') { exit 0 }
if (!$parent.WaitForExit(60000)) { exit 1 }
if (!(Test-UpdateLayout)) { exit 12 }
Remove-Item Env:PAGALINK_UPDATE_WORK,Env:PAGALINK_UPDATE_PARENT,Env:PAGALINK_UPDATE_ROOT,Env:PAGALINK_UPDATE_NAME
function Start-Desktop {
    # Use literal paths and a fresh environment for each launch, including rollback.
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $exe
    $start.WorkingDirectory = $target
    $start.UseShellExecute = $false
    return [Diagnostics.Process]::Start($start)
}
try {
    [IO.Directory]::Move($target, $old)
    [IO.Directory]::Move($new, $target)
    $env:PAGALINK_UPDATE_LAUNCH = $workName
    $child = Start-Desktop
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
    [void](Start-Desktop)
    exit 1
}
Remove-Item -LiteralPath $old -Recurse -Force
Remove-Item -LiteralPath $ready,$launched
[IO.Directory]::Delete($work)
