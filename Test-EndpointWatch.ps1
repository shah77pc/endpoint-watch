#requires -Version 5.1
$ErrorActionPreference = 'Stop'
foreach ($file in Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1') {
    $tokens = $null
    $errors = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw "$($file.Name): $errors" }
}
$log = [IO.Path]::GetTempFileName()
try {
    $rows = @(& "$PSScriptRoot\EndpointWatch.ps1" -SkipInline -IncludeModules -MaxFileChecks 10 -Iterations 2 -JsonLines $log)
    $parsed = @(Get-Content -LiteralPath $log | ForEach-Object { ConvertFrom-Json -InputObject $_ })
    if (-not $rows.Count -or $rows.Count -ne $parsed.Count) { throw 'JSON Lines count mismatch' }
    $inventory = @($parsed | Where-Object { $_.Kind -eq 'Coverage' -and $_.Detail -like 'Process paths accessible:*' })
    if ($inventory.Count -ne 2) { throw 'Expected two inventory summaries' }
    if (@($parsed | Where-Object { -not $_.ScanUtc }).Count) { throw 'Missing scan timestamp' }
    if (@($parsed | Where-Object { $_.Detail -like 'HookConfig unavailable:*' }).Count) { throw 'HookConfig module failed' }
    'EndpointWatch smoke test passed.'
} finally { Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue }
