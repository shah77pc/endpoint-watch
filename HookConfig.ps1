function Get-EndpointHookConfig {
    <#
    .SYNOPSIS
        Reads machine-wide DLL loading and image debugger settings without modifying the registry.
    .DESCRIPTION
        Checks each applicable HKLM registry view. IFEO coverage is limited to
        image-wide Debugger values; per-path filter subkeys are not inspected.
        A configured value does not prove execution or malicious activity.
    #>
    [CmdletBinding()]
    param()

    function New-HookConfigSignal {
        param([string]$Kind, [string]$Severity, [string]$Path, [string]$Detail)
        [pscustomobject]@{ Kind = $Kind; Severity = $Severity; Path = $Path; Detail = $Detail }
    }

    $locations = [ordered]@{
        AppInit = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
        AppCert = 'SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
        IFEODebugger = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    }
    $views = @([Microsoft.Win32.RegistryView]::Registry32)
    if ([Environment]::Is64BitOperatingSystem) { $views += [Microsoft.Win32.RegistryView]::Registry64 }
    $literal = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames

    foreach ($view in $views) {
        $base = $null
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        } catch {
            New-HookConfigSignal CoverageError Warning "HKLM [$view]" $_.Exception.Message
            continue
        }
        try {
            foreach ($kind in $locations.Keys) {
                # The SYSTEM hive is shared across WOW64 views.
                if ($kind -eq 'AppCert' -and $view -ne $views[0]) { continue }
                $relativePath = $locations[$kind]
                $label = if ($kind -eq 'AppCert') { 'shared' } else { [string]$view }
                $path = "HKLM\$relativePath [$label]"
                $key = $null
                try {
                    $key = $base.OpenSubKey($relativePath, $false)
                    if ($null -eq $key) { continue }
                    switch ($kind) {
                        'AppInit' {
                            $dlls = $key.GetValue('AppInit_DLLs', $null, $literal)
                            if (-not [string]::IsNullOrWhiteSpace(($dlls -join ', '))) {
                                $load = $key.GetValue('LoadAppInit_DLLs', $null, $literal)
                                $signed = $key.GetValue('RequireSignedAppInit_DLLs', $null, $literal)
                                $severity = if ($load -is [int] -and $load -eq 0) { 'Info' } else { 'Warning' }
                                $detail = 'AppInit_DLLs={0}; LoadAppInit_DLLs={1}; RequireSignedAppInit_DLLs={2}' -f `
                                    ($dlls -join ', '), ($load -join ', '), ($signed -join ', ')
                                New-HookConfigSignal $kind $severity $path $detail
                            }
                        }
                        'AppCert' {
                            foreach ($name in $key.GetValueNames()) {
                                $valueLabel = if ($name.Length -eq 0) { '(Default)' } else { $name }
                                try {
                                    $dll = $key.GetValue($name, $null, $literal)
                                    if (-not [string]::IsNullOrWhiteSpace(($dll -join ', '))) {
                                        New-HookConfigSignal $kind Warning $path ('{0}={1}' -f $valueLabel, ($dll -join ', '))
                                    }
                                } catch {
                                    New-HookConfigSignal CoverageError Warning $path ('{0}: {1}' -f $valueLabel, $_.Exception.Message)
                                }
                            }
                        }
                        'IFEODebugger' {
                            foreach ($name in $key.GetSubKeyNames()) {
                                $imagePath = "HKLM\$relativePath\$name [$label]"
                                $image = $null
                                try {
                                    $image = $key.OpenSubKey($name, $false)
                                    if ($null -eq $image) { continue }
                                    $debugger = $image.GetValue('Debugger', $null, $literal)
                                    if (-not [string]::IsNullOrWhiteSpace(($debugger -join ', '))) {
                                        New-HookConfigSignal $kind Warning $imagePath ('Debugger={0}' -f ($debugger -join ', '))
                                    }
                                } catch {
                                    New-HookConfigSignal CoverageError Warning $imagePath $_.Exception.Message
                                } finally {
                                    if ($null -ne $image) { $image.Dispose() }
                                }
                            }
                        }
                    }
                } catch {
                    New-HookConfigSignal CoverageError Warning $path $_.Exception.Message
                } finally {
                    if ($null -ne $key) { $key.Dispose() }
                }
            }
        } finally {
            $base.Dispose()
        }
    }
}
