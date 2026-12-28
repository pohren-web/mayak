#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Removes the Mayak Windows service, its firewall rule and program files.

.DESCRIPTION
    The database, secrets and logs are KEPT unless -RemoveData is given, so a
    later install picks up where this one left off.

.EXAMPLE
    .\uninstall.ps1
.EXAMPLE
    .\uninstall.ps1 -RemoveData
#>
[CmdletBinding()]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'Mayak'),
    # also delete the database, secrets and logs (cannot be undone)
    [switch] $RemoveData
)

$ErrorActionPreference = 'Stop'
$ServiceId = 'Mayak'
Set-Location -LiteralPath $env:SystemRoot   # never sit inside the folder being deleted

# Where did this installation keep its data? The service command line carries
# --data-dir when a custom folder was chosen, its Environment value DATA_DIR
# (read before the service is removed).
$dataDir = Join-Path $env:ProgramData 'Mayak\data'
$svcInfo = Get-CimInstance Win32_Service -Filter "Name='$ServiceId'" -ErrorAction SilentlyContinue
if ($svcInfo -and $svcInfo.PathName -match '--data-dir\s+"([^"]+)"') {
    $dataDir = $Matches[1]
} elseif ($svcInfo -and $svcInfo.PathName -match '--data-dir\s+(\S+)') {
    $dataDir = $Matches[1]
}
$reg = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceId" -ErrorAction SilentlyContinue
foreach ($e in @($reg.Environment)) {
    if ($e -match '^DATA_DIR=(.+)$') { $dataDir = $Matches[1] }
}
$mayakDir = Join-Path $env:ProgramData 'Mayak'
$default = $dataDir.TrimEnd('\') -eq (Join-Path $mayakDir 'data')
$logDir = Join-Path $dataDir 'logs'
if ($default) { $logDir = Join-Path $mayakDir 'logs' }

# Deletes what Mayak made in a folder, and the folder when nothing else is in
# it. A folder chosen by hand may hold somebody else's files (audit D20).
function Remove-Own([string] $Dir, [string[]] $Names) {
    if (-not (Test-Path -LiteralPath $Dir)) { return }
    foreach ($item in @(Get-ChildItem -LiteralPath $Dir -Force)) {
        foreach ($n in $Names) {
            if ($item.Name -like $n) {
                Write-Host "==> Deleting $($item.FullName)" -ForegroundColor Yellow
                Remove-Item -LiteralPath $item.FullName -Recurse -Force
                break
            }
        }
    }
    $left = @(Get-ChildItem -LiteralPath $Dir -Force)
    if ($left.Count) {
        Write-Host "    kept: $Dir - $($left.Count) file(s) or folder(s) there are not Mayak's" -ForegroundColor Yellow
    } else {
        Remove-Item -LiteralPath $Dir -Force
    }
}

$svc = Get-Service -Name $ServiceId -ErrorAction SilentlyContinue
if ($svc) {
    Write-Host "==> Stopping and removing the '$ServiceId' service" -ForegroundColor Cyan
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceId -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    $exe = Join-Path $InstallDir 'mayak.exe'
    $winsw = Join-Path $InstallDir 'mayak-service.exe'
    if (Test-Path -LiteralPath $winsw) {
        & $winsw uninstall | Out-Null                  # v0.2.0 (WinSW)
    } elseif (Test-Path -LiteralPath $exe) {
        & $exe service uninstall | Out-Null
    } else {
        & sc.exe delete $ServiceId | Out-Null
    }
    for ($i = 0; $i -lt 30 -and (Get-Service -Name $ServiceId -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
}

Write-Host '==> Removing firewall rules' -ForegroundColor Cyan
Get-NetFirewallRule -DisplayName 'Mayak*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule

if (Test-Path -LiteralPath $InstallDir) {
    Write-Host "==> Removing $InstallDir" -ForegroundColor Cyan
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}

if ($RemoveData) {
    Remove-Own $logDir @('mayak.log', 'mayak.log.*')
    if (-not $default) { # up to 0.7.41 the log was beside the data folder, whatever that was
        $parent = Split-Path -Parent $dataDir
        if ($parent) {
            $oldLogs = Join-Path $parent 'logs'
            if (Test-Path -LiteralPath (Join-Path $oldLogs 'mayak.log')) { Remove-Own $oldLogs @('mayak.log', 'mayak.log.*') }
        }
    }
    Remove-Own $dataDir @('mayak.db', 'mayak.db-wal', 'mayak.db-shm', 'mayak.db.pre-v*.bak', '.secrets.json*', '.secrets-*.tmp', 'tls', 'geoip', 'exports')
    if ($default -and (Test-Path -LiteralPath $mayakDir) -and -not (Get-ChildItem -LiteralPath $mayakDir -Force)) {
        Remove-Item -LiteralPath $mayakDir -Force
    }
    Write-Host 'Mayak removed, including its data.' -ForegroundColor Green
} else {
    Write-Host 'Mayak removed. Data kept in:' -ForegroundColor Green
    Write-Host "  $dataDir"
    Write-Host "  $logDir"
    Write-Host 'Run with -RemoveData to delete it as well.'
}
