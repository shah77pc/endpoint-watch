#requires -Version 5.1
[CmdletBinding()]
param()

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$cli = Join-Path $PSScriptRoot 'EndpointWatch.ps1'

function Assert-Equal($Expected, $Actual, [string]$Message) {
    if ($Expected -cne $Actual) { throw "$Message (expected '$Expected', got '$Actual')" }
}

function Assert-InvalidParameter([string]$Name, [int]$Value) {
    $arguments = @{ SkipInline = $true; $Name = $Value }
    try {
        $null = & $cli @arguments
    } catch [System.Management.Automation.ParameterBindingException] {
        if ($_.FullyQualifiedErrorId -notlike 'ParameterArgumentValidationError,*') { throw }
        Assert-Equal $Name $_.Exception.ParameterName 'Rejected parameter name'
        return
    }
    throw "Expected -$Name $Value to fail parameter validation"
}

foreach ($case in @(
    @{ Name = 'IntervalSeconds'; Value = -1 }, @{ Name = 'IntervalSeconds'; Value = 86401 },
    @{ Name = 'Iterations'; Value = 0 }, @{ Name = 'Iterations'; Value = 10001 },
    @{ Name = 'MaxFileChecks'; Value = 0 }, @{ Name = 'MaxFileChecks'; Value = 10001 }
)) {
    Assert-InvalidParameter $case.Name $case.Value
}

$log = [IO.Path]::GetTempFileName()
try {
    # Limit inventory to the current PowerShell process. Skip native hook sampling
    # and keep assertions independent of registry contents and process permissions.
    function Get-Process {
        [CmdletBinding()]
        param()
        Microsoft.PowerShell.Management\Get-Process -Id $PID
    }
    $first = @(& $cli -SkipInline -MaxFileChecks 1 -JsonLines $log)
    $next = @(& $cli -SkipInline -IncludeModules -MaxFileChecks 1 -Iterations 2 -JsonLines $log)
    $emitted = @($first + $next)
    $written = @(Get-Content -LiteralPath $log | ForEach-Object { ConvertFrom-Json -InputObject $_ })
    Assert-Equal $emitted.Count $written.Count 'JSON Lines append count'

    for ($index = 0; $index -lt $emitted.Count; $index++) {
        $row = $written[$index]
        $fields = @('Kind', 'Severity', 'Path', 'Detail', 'ScanUtc')
        if ($null -ne $emitted[$index].PSObject.Properties['ProcessId']) { $fields += 'ProcessId' }
        foreach ($field in $fields) {
            if ($null -eq $row.PSObject.Properties[$field]) { throw "Row $index lacks $field" }
            # Newer PowerShell versions may deserialize JSON timestamps to DateTime.
            $value = $row.$field
            if ($field -eq 'ScanUtc' -and $value -is [DateTime]) { $value = $value.ToUniversalTime().ToString('o') }
            Assert-Equal $emitted[$index].$field $value "JSON Lines row $index field $field"
        }
        $stamp = [DateTimeOffset]::ParseExact($emitted[$index].ScanUtc, 'o', [Globalization.CultureInfo]::InvariantCulture)
        Assert-Equal ([TimeSpan]::Zero) $stamp.Offset "Row $index UTC offset"
    }

    foreach ($run in @(
        @{ Rows = $first; Scans = 1; Modules = 'False' },
        @{ Rows = $next; Scans = 2; Modules = 'True' }
    )) {
        $summaries = @($run.Rows | Where-Object { $_.Kind -eq 'Coverage' -and $_.Detail -like 'Process paths accessible:*' })
        $skips = @($run.Rows | Where-Object { $_.Kind -eq 'Coverage' -and $_.Detail -eq 'Inline hook sampling disabled' })
        Assert-Equal $run.Scans $summaries.Count 'Inventory summaries per invocation'
        Assert-Equal $run.Scans $skips.Count 'Inline skip records per invocation'
        for ($scan = 0; $scan -lt $summaries.Count; $scan++) {
            $summary = $summaries[$scan]
            if ($summary.Detail -notmatch '^Process paths accessible: [0-9]+; unavailable: [0-9]+; unique file checks attempted: (?<Checks>[0-9]+); loaded modules requested: (?<Modules>True|False)$') {
                throw "Unexpected inventory summary: $($summary.Detail)"
            }
            Assert-Equal $run.Modules $Matches.Modules 'Module switch in inventory summary'
            if ([int]$Matches.Checks -gt 1) { throw 'Scan exceeded the one-file check budget' }
            Assert-Equal 'Info' $skips[$scan].Severity 'Inline skip severity'
            Assert-Equal $summary.ScanUtc $skips[$scan].ScanUtc 'Summary and inline skip share a scan timestamp'
        }
    }
    'EndpointWatch CLI regression tests passed.'
} finally {
    Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
}
