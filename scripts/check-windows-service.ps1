# Check only script syntax and the effective-policy predicate. Never start an
# installer, touch the registry, or issue a DNS query on the build host.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$windows = Join-Path $PSScriptRoot '../packaging/windows'
$checker = Join-Path $windows 'check-nrpt.ps1'
foreach ($file in @($checker, (Join-Path $windows 'network.ps1'), (Join-Path $PSScriptRoot 'package-windows.ps1'))) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw "Could not parse $file. $errors" }
}

function Test-PagaLinkEffectivePolicy([string]$scenario, [int]$expectedExit) {
    $probe = @{calls=0}
    function Get-PagaLinkFixtureKey([string]$LiteralPath) {
        if ($LiteralPath -ne 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig') {
            throw 'Unexpected registry path'
        }
        $key = [pscustomobject]@{PSChildName='{50414741-4c4e-4b56-8172-123456789abc}'}
        Add-Member -InputObject $key -MemberType ScriptMethod -Name GetValue -Value {
            param($name)
            if ($name -ne 'Name') { throw 'Unexpected value' }
            @('.sub.test','corp.test')
        }
        if ($scenario -eq 'foreign') { $key.PSChildName = '{ffffffff-ffff-4b56-8172-123456789abc}' }
        $key
    }
    function Get-PagaLinkFixturePolicy([switch]$Effective) {
        if (!$Effective) { throw 'Effective policy must be checked' }
        $probe.calls++
        $domains = @('.sub.test','corp.test')
        $servers = @('198.19.0.2')
        switch ($scenario) {
            'partial'    { $domains = @('.sub.test') }
            'exact'      { $domains = @('sub.test','corp.test') }
            'redirected' { $servers = @('192.0.2.2') }
            'mixed'      { $servers += '192.0.2.2' }
            'delayed'    { if ($probe.calls -eq 1) { $domains = @() } }
        }
        [pscustomobject]@{Namespace=$domains; NameServers=$servers}
    }
    function Wait-PagaLinkFixture([int]$Milliseconds) {
        if ($Milliseconds -le 0) { throw 'Expected a bounded delay' }
    }
    # Local aliases isolate the checker's three system calls for this one case.
    Set-Alias -Scope Local -Name Get-ChildItem -Value Get-PagaLinkFixtureKey
    Set-Alias -Scope Local -Name Get-DnsClientNrptPolicy -Value Get-PagaLinkFixturePolicy
    Set-Alias -Scope Local -Name Start-Sleep -Value Wait-PagaLinkFixture
    & $checker
    if ($LASTEXITCODE -ne $expectedExit) { throw "Unexpected NRPT result for $scenario" }
    if ($scenario -eq 'foreign' -and $probe.calls -ne 0) { throw 'Unexpected policy read' }
    if ($scenario -eq 'delayed' -and $probe.calls -ne 2) { throw 'Expected one retry' }
}

Test-PagaLinkEffectivePolicy 'valid' 0
Test-PagaLinkEffectivePolicy 'delayed' 0
foreach ($test in 'foreign', 'partial', 'exact', 'redirected', 'mixed') {
    Test-PagaLinkEffectivePolicy $test 1
}
Write-Output 'Windows network component scripts and seven NRPT fixtures passed'
exit 0
