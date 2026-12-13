#requires -Version 5.1
[CmdletBinding()]
param([switch]$IncludeModules, [switch]$SkipInline, [ValidateRange(0,86400)][int]$IntervalSeconds = 0, [ValidateRange(1,10000)][int]$Iterations = 1, [ValidateRange(1,10000)][int]$MaxFileChecks = 500, [string]$JsonLines)

Set-StrictMode -Version 2
function New-EndpointRecord($Kind, $Severity, $Path, $Detail, $ProcessId = $null) {
    [pscustomobject]@{ Kind = $Kind; Severity = $Severity; Path = $Path; Detail = $Detail; ProcessId = $ProcessId }
}
function Test-UserLocation([string]$Path) {
    foreach ($root in @($env:USERPROFILE, $env:TEMP, "$env:SystemDrive\Users\Public", "$env:SystemRoot\Temp")) {
        if ($root -and $Path.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Get-FileEvidence([string]$Path, [hashtable]$Cache, [int]$ProcessId) {
    if (-not $Cache.ContainsKey($Path)) {
        if ($Cache.Count -ge $MaxFileChecks) {
            New-EndpointRecord Coverage Info $Path 'File check budget exhausted' $ProcessId
            return
        }
        try {
            if ($Path -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($Path.Substring(0,3)).DriveType -ne 'Fixed') {
                New-EndpointRecord Coverage Info $Path 'Non-local or unsupported path; file not opened' $ProcessId
                return
            }
            $item = Get-Item -LiteralPath $Path -ErrorAction Stop
            for ($entry = $item; $null -ne $entry; ) {
                if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    New-EndpointRecord Coverage Info $Path 'Reparse point in path; file not checked' $ProcessId
                    return
                }
                if ($entry -is [IO.FileInfo]) { $entry = $entry.Directory } else { $entry = $entry.Parent }
            }
            $status = [string](Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop).Status
            $Cache[$Path] = $status
        } catch {
            $Cache[$Path] = 'Unavailable'
        }
    }
    $status = $Cache[$Path]
    if ($status -eq 'Unavailable') {
        New-EndpointRecord Coverage Info $Path 'File trust check unavailable' $ProcessId
    } elseif ($status -eq 'HashMismatch') {
        New-EndpointRecord FileTrust High $Path 'Authenticode hash mismatch' $ProcessId
    } elseif ($status -ne 'Valid' -and (Test-UserLocation $Path)) {
        New-EndpointRecord FileTrust Review $Path "Authenticode status $status in a typical user-writable location" $ProcessId
    }
}
function Invoke-EndpointScan {
    $cache = @{}
    $accessible = 0
    $inaccessible = 0
    foreach ($process in Get-Process -ErrorAction Stop) {
        try {
            $processId = $process.Id
            try { $path = $process.Path } catch { $path = $null }
            if ($path) {
                $accessible++
                Get-FileEvidence $path $cache $processId
            } else {
                $inaccessible++
            }
            if ($IncludeModules -and $path) {
                try { $modules = @($process.Modules) } catch {
                    New-EndpointRecord Coverage Info $path 'Module enumeration unavailable' $processId
                    continue
                }
                if (-not $modules.Count) { New-EndpointRecord Coverage Info $path 'No modules enumerated' $processId }
                foreach ($module in $modules) {
                    if ($module.FileName -and $module.FileName -ne $path) { Get-FileEvidence $module.FileName $cache $processId }
                }
            }
        } finally { $process.Dispose() }
    }
    New-EndpointRecord Coverage Info $null "Process paths accessible: $accessible; unavailable: $inaccessible; unique file checks attempted: $($cache.Count); loaded modules requested: $IncludeModules"
    foreach ($source in @('HookConfig', 'InlineHooks')) {
        if ($SkipInline -and $source -eq 'InlineHooks') {
            New-EndpointRecord Coverage Info $null 'Inline hook sampling disabled'
            continue
        }
        $script = Join-Path $PSScriptRoot "$source.ps1"
        try {
            . $script
            & "Get-Endpoint$source"
        } catch {
            New-EndpointRecord Coverage Info $null "${source} unavailable: $($_.Exception.Message)"
        }
    }
}

for ($i = 0; $i -lt $Iterations; $i++) {
    $stamp = [DateTime]::UtcNow.ToString('o')
    Invoke-EndpointScan | ForEach-Object {
        $_ | Add-Member -NotePropertyName ScanUtc -NotePropertyValue $stamp -Force
        if ($JsonLines) { $_ | ConvertTo-Json -Depth 5 -Compress | Add-Content -LiteralPath $JsonLines -Encoding UTF8 -ErrorAction Stop }
        $_
    }
    if ($IntervalSeconds -and $i + 1 -lt $Iterations) { Start-Sleep -Seconds $IntervalSeconds }
}
