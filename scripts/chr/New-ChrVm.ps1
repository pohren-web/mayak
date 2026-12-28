#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Creates a MikroTik CHR (Cloud Hosted Router) virtual machine in Hyper-V
    for Mayak integration tests (ADR-0002).

.DESCRIPTION
    - Generation 1 VM (CHR on Hyper-V needs Gen1), static memory, 1 vCPU.
    - Copies the downloaded VHDX, so the original stays pristine and the VM can
      be recreated from it at any time.
    - Connects the VM to "Default Switch" (NAT): the CHR gets an address by
      DHCP on ether1, reachable from this PC only, not from the LAN.
    - Starts the VM. Nothing else on the host is changed.

    Download the image first: https://mikrotik.com/download -> Cloud Hosted
    Router -> VHDX image (stable), unzip it.

.EXAMPLE
    .\New-ChrVm.ps1 -VhdxPath "$env:USERPROFILE\Downloads\chr-7.20.vhdx"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $VhdxPath,

    [string] $Name = 'mayak-chr',
    [ValidateRange(256, 4096)]
    [int] $MemoryMB = 512,
    [string] $SwitchName = 'Default Switch',
    [string] $VmRoot = (Join-Path $env:USERPROFILE 'HyperV')
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable Hyper-V)) { throw 'The Hyper-V PowerShell module is not installed.' }
if (-not (Test-Path -LiteralPath $VhdxPath)) { throw "VHDX not found: $VhdxPath" }
if ([IO.Path]::GetExtension($VhdxPath) -ne '.vhdx') { throw 'Expected a .vhdx file (unzip the download first).' }
if (Get-VM -Name $Name -ErrorAction SilentlyContinue) {
    throw "A VM named '$Name' already exists. Remove it in Hyper-V Manager or pass -Name."
}
if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    throw "Virtual switch '$SwitchName' not found (Get-VMSwitch lists the available ones)."
}

$vmDir = Join-Path $VmRoot $Name
New-Item -ItemType Directory -Force -Path $vmDir | Out-Null
$disk = Join-Path $vmDir ([IO.Path]::GetFileName($VhdxPath))
Write-Host "==> Copying $VhdxPath to $disk"
Copy-Item -LiteralPath $VhdxPath -Destination $disk -Force

Write-Host "==> Creating Generation 1 VM '$Name' ($MemoryMB MB, 1 vCPU)"
New-VM -Name $Name -Generation 1 -MemoryStartupBytes ($MemoryMB * 1MB) -Path $VmRoot -SwitchName $SwitchName | Out-Null
Set-VM -Name $Name -StaticMemory -ProcessorCount 1 -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
Add-VMHardDiskDrive -VMName $Name -ControllerType IDE -ControllerNumber 0 -ControllerLocation 0 -Path $disk

Write-Host "==> Starting '$Name'"
Start-VM -Name $Name

Write-Host ''
Write-Host "CHR VM '$Name' is running." -ForegroundColor Green
Write-Host 'Next (in Hyper-V Manager -> Connect, i.e. the VM console):'
Write-Host '  1. Log in as admin with an EMPTY password; answer n to the licence question;'
Write-Host '     set a new admin password when asked.'
Write-Host '  2. /ip address print            -> note the ether1 address (172.x.x.x)'
Write-Host '  3. /user add name=mayak-ro group=read password=<a new password>'
Write-Host '  4. Fill in test\lab\.env from test\lab\.env.example (it is git-ignored).'
