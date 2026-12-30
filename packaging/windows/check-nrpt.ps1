# Check the effective policy from DNS Client, never issue network probes.
$ErrorActionPreference = 'Stop'
$root = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
$expected = @{}
foreach ($key in (Get-ChildItem -LiteralPath $root)) {
    if ($key.PSChildName -match '^\{50414741-4c4e-4b56-[0-9a-f]{4}-[0-9a-f]{12}\}$') {
        foreach ($domain in $key.GetValue('Name')) { $expected[$domain] = $true }
    }
}
if (!$expected.Count) { exit 1 }
for ($attempt = 0; $attempt -lt 6; $attempt++) {
    $active = @{}
    foreach ($policy in (Get-DnsClientNrptPolicy -Effective)) {
        foreach ($domain in $policy.Namespace) {
            if ($expected.ContainsKey($domain)) {
                if (($policy.NameServers -join ',') -ne '198.19.0.2') { exit 1 }
                $active[$domain] = $true
            }
        }
    }
    if ($active.Count -eq $expected.Count) { exit 0 }
    Start-Sleep -Milliseconds 250
}
exit 1
