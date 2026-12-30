# Check script syntax, staging predicates and effective policy. Never start an
# installer, touch the registry, or issue a DNS query on the build host.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$windows = Join-Path $PSScriptRoot '../packaging/windows'
$checker = Join-Path $windows 'check-nrpt.ps1'
foreach ($file in @($checker, (Join-Path $windows 'network.ps1'), (Join-Path $PSScriptRoot 'package-windows.ps1'))) {
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw "Could not parse $file. $errors" }
    if ([IO.Path]::GetFileName($file) -eq 'network.ps1') {
        # Load only the tested functions, never the install/remove body.
        $checks = $ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -in 'Require-Hash','Require-Signature','Assert-AppPair',
                    'New-ServiceControlStartInfo','Invoke-ServiceControl','Test-InstalledDriver'
        }, $false)
        if ($checks.Count -ne 6) { throw 'Missing installer functions' }
        foreach ($check in $checks) { . ([scriptblock]::Create($check.Extent.Text)) }
    }
}

function Test-PagaLinkServiceControl {
    # Substitute the current PowerShell executable. Never invoke the real sc.exe.
    $sc = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $command = 'failure Fixture reset= 86400 actions= restart/5000'
    $start = New-ServiceControlStartInfo $command
    if (!$start.CreateNoWindow -or $start.UseShellExecute -or
        $start.FileName -ne $sc -or $start.Arguments -ne $command) {
        throw 'Expected a windowless service command with the original arguments'
    }
    foreach ($code in 0,17) {
        $actual = Invoke-ServiceControl "-NoLogo -NoProfile -NonInteractive -Command exit $code"
        if ($actual -ne $code) { throw "Expected service command exit code $code" }
    }
}
Test-PagaLinkServiceControl

function Test-DriverReuse {
    function Get-FileHash([string]$LiteralPath,[string]$Algorithm) {
        [pscustomobject]@{Hash=$hashes[$LiteralPath]}
    }
    function Get-AuthenticodeSignature([string]$LiteralPath) {
        [pscustomobject]@{Status=$status;SignerCertificate=@{Thumbprint='fixture'}}
    }
    $hashes = @{driver='a' * 64;license='b' * 64}
    $status = 'Valid'
    if (!(Test-InstalledDriver driver license $hashes.driver $hashes.license)) { throw 'Expected reuse' }
    if (Test-InstalledDriver driver license $hashes.license $hashes.license) { throw 'Wrong driver' }
    if (Test-InstalledDriver driver license $hashes.driver $hashes.driver) { throw 'Wrong license' }
    $status = 'HashMismatch'
    if (Test-InstalledDriver driver license $hashes.driver $hashes.license) { throw 'Invalid signature' }
}
Test-DriverReuse

function Test-PagaLinkStaging([string]$scenario,[bool]$accept) {
    $hashes = @{client='a' * 64;service='b' * 64;proof='c' * 64}
    $expected = $hashes.Clone()
    $signatures = @{client='NotSigned';service='NotSigned';driver='NotSigned'}
    if ($scenario -in 'signed','mixed','publishers','missing') { $expected.proof = '' }
    if ($scenario -in 'signed','mixed','publishers') { $signatures.client = 'Valid' }
    if ($scenario -in 'signed','publishers') { $signatures.service = 'Valid' }
    if ($scenario -eq 'invalid') { $signatures.service = 'HashMismatch' }
    if ($scenario -in 'client','service','proof') { $hashes[$scenario] = 'e' * 64 }
    function Get-PagaLinkFixtureHash([string]$LiteralPath,[string]$Algorithm) {
        if ($Algorithm -ne 'SHA256') { throw 'Expected SHA256' }
        [pscustomobject]@{Hash=$hashes[$LiteralPath]}
    }
    function Get-PagaLinkFixtureSignature([string]$LiteralPath) {
        $publisher = if ($scenario -eq 'publishers' -and $LiteralPath -eq 'service') { 'other' } else { 'one' }
        [pscustomobject]@{Status=$signatures[$LiteralPath];SignerCertificate=@{Thumbprint=$publisher}}
    }
    Set-Alias -Scope Local -Name Get-FileHash -Value Get-PagaLinkFixtureHash
    Set-Alias -Scope Local -Name Get-AuthenticodeSignature -Value Get-PagaLinkFixtureSignature
    $passed = $true
    try {
        Assert-AppPair 'client' 'service' 'proof' $expected
        if ($scenario -eq 'driver') { [void](Require-Signature 'driver') }
    } catch {
        if ($accept) { throw }
        $passed = $false
    }
    if ($passed -ne $accept) { throw "Unexpected staging result for $scenario" }
}
Test-PagaLinkStaging 'signed' $true
Test-PagaLinkStaging 'attested' $true
foreach ($test in 'client','service','proof','mixed','publishers','missing','invalid','driver') {
    Test-PagaLinkStaging $test $false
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
Write-Output 'Windows network scripts, windowless service control, ten staging and seven NRPT fixtures passed'
exit 0
