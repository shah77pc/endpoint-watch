#requires -Version 5.1

function Get-EndpointInlineHookTelemetry {
    <#
    .SYNOPSIS
    Compares selected ntdll export entry bytes in local processes, read-only.
    .DESCRIPTION
    The current PowerShell process supplies the reference; it is not a trusted
    clean baseline. Only matching ntdll paths and image sizes are compared.
    Use a native PowerShell host for native processes and a matching host for
    other architectures. Protected, inaccessible, and exiting processes may
    be skipped. This is a point-in-time comparison of selected entry bytes,
    not an integrity verdict. Shared modifications can match the reference;
    hotpatches, instrumentation, or different image builds can cause mismatches.
    No import tables, branch destinations, or code beyond the sampled bytes
    are inspected. Only a few entry detour forms are recognized.
    #>
    [CmdletBinding()]
    param([ValidateRange(0, 2147483647)][int[]] $ProcessId)

    $ErrorActionPreference = 'Stop'
    if (-not ('EndpointWatch.InlineReadOnly' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace EndpointWatch {
    public static class InlineReadOnly {
        [DllImport("kernel32.dll", SetLastError=true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", ExactSpelling=true, CharSet=CharSet.Ansi)]
        public static extern IntPtr GetProcAddress(IntPtr module, string name);
        [DllImport("kernel32.dll", SetLastError=true)]
        private static extern bool ReadProcessMemory(IntPtr process, IntPtr address,
            [Out] byte[] buffer, UIntPtr count, out UIntPtr read);
        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr handle);
        public static byte[] ReadEntry(IntPtr process, IntPtr address, uint count) {
            byte[] buffer = new byte[count];
            UIntPtr read;
            if (!ReadProcessMemory(process, address, buffer, new UIntPtr(count), out read) ||
                read.ToUInt64() != count) return null;
            return buffer;
        }
        public static string Classify(byte[] b) {
            if (b[0] == 0xe9 || b[0] == 0xeb) return "RelativeJump";
            if (b[0] == 0xff && b[1] == 0x25) return "IndirectJump";
            if (b[0] == 0x48 && b[1] == 0xb8 && b[10] == 0xff && b[11] == 0xe0)
                return "MoveThenJump";
            if (b[0] == 0x49 && b[1] == 0xbb && b[10] == 0x41 && b[11] == 0xff && b[12] == 0xe3)
                return "MoveThenJump";
            return "Unclassified";
        }
    }
}
'@
    }

    $exports = 'NtOpenProcess', 'NtReadVirtualMemory', 'NtCreateFile', 'NtQueryInformationProcess',
        'NtQuerySystemInformation', 'NtProtectVirtualMemory', 'NtMapViewOfSection'
    $sampleSize = 16
    $reference = @{}
    $referencePath = $null
    $referenceSize = 0
    $referenceError = $null
    $self = $null
    try {
        $self = [Diagnostics.Process]::GetCurrentProcess()
        $localModule = $self.Modules | Where-Object ModuleName -EQ 'ntdll.dll' | Select-Object -First 1
        if (-not $localModule) { throw 'Cannot find scanner ntdll.dll.' }
        $referencePath = $localModule.FileName
        $referenceSize = $localModule.ModuleMemorySize
        foreach ($name in $exports) {
            $address = [EndpointWatch.InlineReadOnly]::GetProcAddress($localModule.BaseAddress, $name)
            $rva = $address.ToInt64() - $localModule.BaseAddress.ToInt64()
            # Reject missing/forwarded exports and samples crossing image bounds.
            if ($address -eq [IntPtr]::Zero -or $rva -lt 0 -or $rva -gt ($referenceSize - $sampleSize)) { continue }
            $bytes = [EndpointWatch.InlineReadOnly]::ReadEntry([EndpointWatch.InlineReadOnly]::GetCurrentProcess(), $address, $sampleSize)
            if ($null -eq $bytes) { continue }
            $reference[$name] = @{ Rva = $rva; Bytes = [BitConverter]::ToString($bytes) }
        }
        if ($reference.Count -eq 0) { throw 'No reference exports could be read.' }
    }
    catch { $referenceError = $_.Exception.Message }
    finally { if ($self) { $self.Dispose() } }

    if (-not $PSBoundParameters.ContainsKey('ProcessId')) {
        $ProcessId = @(Get-Process | ForEach-Object { try { $_.Id } finally { $_.Dispose() } })
    }
    foreach ($targetId in ($ProcessId | Sort-Object -Unique)) {
        $process = $null
        $handle = [IntPtr]::Zero
        $compared = 0
        $unreadable = @()
        $findings = @()
        $processName = $null
        $status = 'Skipped'
        $reason = $referenceError
        try {
            if ($referenceError) { throw $referenceError }
            $process = [Diagnostics.Process]::GetProcessById($targetId)
            $processName = $process.ProcessName
            if ($targetId -eq $PID) { throw 'Scanner process supplies the reference.' }
            # PROCESS_VM_READ only; no access for writes or remote thread creation.
            $handle = [EndpointWatch.InlineReadOnly]::OpenProcess(0x0010, $false, $targetId)
            if ($handle -eq [IntPtr]::Zero) { throw 'Cannot open process for memory reads.' }
            $module = $process.Modules | Where-Object {
                $_.ModuleName -eq 'ntdll.dll' -and $_.FileName -eq $referencePath -and
                    $_.ModuleMemorySize -eq $referenceSize
            } | Select-Object -First 1
            if (-not $module) { throw 'No ntdll.dll matching the scanner image path and size.' }
            foreach ($name in $exports) {
                if (-not $reference.ContainsKey($name)) { continue }
                $entry = $reference[$name]
                $remoteAddress = [IntPtr]($module.BaseAddress.ToInt64() + $entry.Rva)
                $bytes = [EndpointWatch.InlineReadOnly]::ReadEntry($handle, $remoteAddress, $sampleSize)
                if ($null -eq $bytes) { $unreadable += $name; continue }
                $compared++
                if ([BitConverter]::ToString($bytes) -ne $entry.Bytes) {
                    $findings += [pscustomobject]@{
                        Module = 'ntdll.dll'
                        Export = $name
                        Signal = 'EntryBytesDiffer'
                        EntryPattern = [EndpointWatch.InlineReadOnly]::Classify($bytes)
                    }
                }
            }
            if ($compared -eq 0) { throw 'No target entry bytes could be read.' }
            if ($compared -eq $exports.Count) { $status = 'Compared' }
            else { $status = 'Partial'; $reason = 'Some selected exports could not be compared.' }
        }
        catch { $reason = $_.Exception.Message }
        finally {
            if ($handle -ne [IntPtr]::Zero) { [void][EndpointWatch.InlineReadOnly]::CloseHandle($handle) }
            if ($process) { $process.Dispose() }
        }
        [pscustomobject]@{
            ProcessId = $targetId
            ProcessName = $processName
            Status = $status
            Reason = $reason
            Reference = 'ScannerLoadedNtdll'
            ExportsSelected = $exports.Count
            ExportsAvailableInReference = $reference.Count
            ExportsCompared = $compared
            UnreadableExports = @($unreadable)
            Findings = @($findings)
        }
    }
}
