#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs (or upgrades) Mayak as a Windows service.

.DESCRIPTION
    Copies mayak.exe to Program Files and registers the native "Mayak"
    service with `mayak.exe service install`: automatic (delayed) start,
    restart on failure, runs as the virtual account NT SERVICE\Mayak
    (not LocalSystem). The data and log folders are restricted to SYSTEM,
    Administrators and that account. Opens the web port(s) in Windows Firewall
    and waits until the web UI answers.

    HTTPS: -HttpsPort 3443 adds an HTTPS listener. Without your own
    certificate a self-signed one is made (browsers warn once; compare the
    SHA-256 fingerprint printed at the end). Your own certificate: put
    server.crt and server.key into the data folder's "tls" subfolder.
    Syslog: routers can send their logs to UDP 5514 (-SyslogPort, 0 = off);
    the firewall is opened for it. Router commands: Logs page, "Router setup".
    Re-running it upgrades in place: the database and every setting of the
    installed service are kept - mode, read-only, ports, addresses, folders,
    firewall rules - unless a parameter given now says otherwise. All of them
    are printed, with where each comes from, before anything is changed. Two
    steps are never taken on the quiet: a read-only installation may change
    routers again only with -AllowWrites, and the simulator replaces your
    routers only with -Mode demo. An install of
    v0.2.0 (WinSW wrapper) is replaced cleanly; its database is migrated on
    the first start (a backup copy is written next to it first).

.PARAMETER Mode
    demo - built-in simulator with demo devices; contacts no routers
    live - polls real RouterOS devices over SSH / REST API / SNMP
    Default: the mode of the installed service; demo for a new installation.
    A data folder with a database but no installed service: say which.

.PARAMETER Port
    TCP port of the web UI. Default: that of the installed service, else 3000

.EXAMPLE
    .\install.ps1
.PARAMETER HttpsPort
    TCP port for HTTPS, e.g. 3443 (0 = no HTTPS). Default: that of the
    installed service, else 0

.PARAMETER RedirectHttp
    send browsers from HTTP to HTTPS (needs HTTPS; the server does it anyway)

.PARAMETER NoHsts
    stop sending HSTS, when the installed service does (HTTPS_HSTS, --hsts)

.PARAMETER SyslogPort
    UDP and TCP port for router logs (0 = no syslog receiver). Default: that
    of the installed service, else 5514

.PARAMETER SyslogFrom
    the addresses (or subnets) your routers send their logs from, e.g.
    -SyslogFrom "203.0.113.5,203.0.113.6,198.51.100.0/24": the firewall rule
    for syslog lets in nobody else. Syslog has no authentication, so do not
    leave the port open to everybody. Not given: an upgrade keeps the
    addresses of the installed rule (also ones set by hand); a new
    installation opens the port to every address and warns. "Any" opens it
    to every address again.

.PARAMETER ReadOnly
    never change a router: commands, upgrades, service changes, reboots and
    blocking are refused by the server; monitoring and backups go on. An
    upgrade keeps it. The default of a new installation with -Mode live, and
    of a simulator that is switched to -Mode live.

.PARAMETER AllowWrites
    routers may be changed from the web UI (only those an admin has ticked
    there). Nothing else ends a read-only installation (audit D4)

.PARAMETER ListenAddress
    IP address the web UI listens on (and the syslog receiver, unless
    -SyslogListenAddress says otherwise): 127.0.0.1 = this computer only (no
    firewall rule is made for the web UI), 0.0.0.0 = every interface.
    Default: the address of the installed service (an upgrade keeps it, also
    a HOST=... set by hand in the service's registry Environment value);
    for a new installation 127.0.0.1 when it is read-only (-Mode live is,
    without -AllowWrites), otherwise 0.0.0.0

.PARAMETER SyslogListenAddress
    IP address the syslog receiver listens on, when it must differ from
    -ListenAddress: e.g. -ListenAddress 127.0.0.1 -SyslogListenAddress 0.0.0.0
    keeps the web UI on this computer and takes the routers' logs from the
    network (only the syslog rule is made, see -SyslogFrom). Default: the
    address of the installed service (an upgrade keeps it), else the same as
    -ListenAddress. "Same" goes back to -ListenAddress.

.PARAMETER AllowedHosts
    host names the web UI answers to besides addresses, localhost and this
    computer's name, e.g. -AllowedHosts "mayak.example.com". Default: those
    of the installed service (an upgrade keeps them). "None" removes them.

.PARAMETER TrustedProxies
    addresses or networks of a reverse proxy in front of Mayak (nginx, Caddy,
    IIS), e.g. -TrustedProxies 127.0.0.1: only from them are X-Forwarded-For,
    -Proto and -Host believed (the client's address, HTTPS, the host name;
    see docs\REVERSE-PROXY.md). Default: those of the installed service.
    "None" removes them.

.PARAMETER NoFirewall
    leave Windows Firewall alone. An upgrade that finds no rule of Mayak where
    one belongs makes none either

.PARAMETER OpenFirewall
    make the rules again after an installation with -NoFirewall

.PARAMETER AllowPublicProfile
    let the rules also apply to networks marked "Public". An upgrade keeps it
    (and the addresses the rules let in, also when changed by hand)

.EXAMPLE
    .\install.ps1 -Mode live -ListenAddress 0.0.0.0 -Port 8080
.EXAMPLE
    .\install.ps1 -Mode live -HttpsPort 3443 -RedirectHttp
.EXAMPLE
    .\install.ps1 -Mode live -ReadOnly -Port 3000 -SyslogPort 0 -ListenAddress 127.0.0.1
.EXAMPLE
    .\install.ps1 -Mode live -ReadOnly -Port 3000 -ListenAddress 127.0.0.1 -SyslogListenAddress 0.0.0.0 -SyslogPort 5514 -SyslogFrom "192.168.88.0/24"
#>
# The values here are those of a new installation: Resolve-Settings.
[CmdletBinding()]
param(
    [ValidateSet('demo', 'live')]
    [string] $Mode = 'demo',

    [ValidateRange(1, 65535)]
    [int] $Port = 3000,

    [ValidateRange(0, 65535)]
    [int] $HttpsPort = 0,

    [switch] $RedirectHttp,
    [switch] $NoHsts,

    [ValidateRange(0, 65535)]
    [int] $SyslogPort = 5514,

    # empty = keep the installed rule's addresses (see .PARAMETER SyslogFrom)
    [string[]] $SyslogFrom = @(),

    [switch] $ReadOnly,
    [switch] $AllowWrites,

    # empty = keep the installed service's address (see .PARAMETER ListenAddress)
    [string] $ListenAddress = '',

    # empty = keep the installed service's, else as -ListenAddress (see .PARAMETER SyslogListenAddress)
    [string] $SyslogListenAddress = '',

    # empty = keep the installed service's (see .PARAMETER AllowedHosts)
    [string] $AllowedHosts = '',

    # empty = keep the installed service's (see .PARAMETER TrustedProxies)
    [string] $TrustedProxies = '',

    [string] $InstallDir = (Join-Path $env:ProgramFiles 'Mayak'),
    [string] $DataDir = (Join-Path $env:ProgramData 'Mayak\data'),

    # skip the Windows Firewall rule
    [switch] $NoFirewall,
    [switch] $OpenFirewall,
    # also allow the port on networks marked "Public" (off by default)
    [switch] $AllowPublicProfile
)

$ErrorActionPreference = 'Stop'
$ServiceId = 'Mayak'
$Source = $PSScriptRoot

function Write-Step([string] $Message) { Write-Host "==> $Message" -ForegroundColor Cyan }

# One entry of a service's registry Environment value as a flag of the command
# line; nothing for an entry the installer has no parameter for.
function ConvertFrom-EnvironmentEntry([string] $Entry) {
    $flags = @{
        HOST = 'host'; PORT = 'port'; HTTPS_PORT = 'https-port'; HTTPS_HSTS = 'hsts'; SYSLOG_HOST = 'syslog-host'; SYSLOG_PORT = 'syslog-port'
        ALLOWED_HOSTS = 'allowed-hosts'; TRUSTED_PROXIES = 'trusted-proxies'; MAYAK_PROVIDER = 'provider'; DATA_DIR = 'data-dir'
        READ_ONLY = 'read-only'; SEED_DEMO = 'seed-demo'
    }
    $name, $value = $Entry -split '=', 2
    $value = ([string] $value).Trim()
    if ($name -eq 'HTTP_REDIRECT' -and $value -eq 'true') { return @{ Flag = 'http-redirect'; Value = $value } }
    if ($flags.ContainsKey($name)) { return @{ Flag = $flags[$name]; Value = $value } }
}

# What an installed service runs with, by flag ('program': its exe). mayak takes a setting from the
# environment before its command line, so the service's Environment value comes
# first here, too (before 0.6.2 a HOST typed in there by hand was the only way
# to a listen address: attack review A2). READ_ONLY=false is the exception: it
# never takes back --read-only (the server refuses to start with both).
function Get-InstalledSettings([string] $ImagePath, [string[]] $Environment) {
    $set = @{}
    $switches = 'read-only', 'seed-demo', 'http-redirect', 'hsts'
    $words = @([regex]::Matches($ImagePath, '(?:[^\s"]|"[^"]*")+') | ForEach-Object { $_.Value.Replace('"', '') })
    $set['program'] = $words[0]
    for ($i = 1; $i -lt $words.Count; $i++) {
        if ($words[$i] -notmatch '^--?([a-z][a-z-]*)(=.*)?$') { continue }
        $flag = $Matches[1]
        if ($Matches[2]) { $set[$flag] = $Matches[2].Substring(1) }
        elseif ($switches -contains $flag) { $set[$flag] = 'true' }
        elseif ($i + 1 -lt $words.Count) { $i++; $set[$flag] = $words[$i] }
    }
    foreach ($entry in $Environment) {
        $e = ConvertFrom-EnvironmentEntry $entry
        if (-not $e -or -not $e.Value) { continue }   # empty = not set, as in the server
        if ($e.Flag -ne 'read-only') { $set[$e.Flag] = $e.Value }
        elseif ($e.Value -ne 'false') { $set['read-only'] = 'true' }
    }
    return $set
}

# Every setting of this run and where it comes from: a parameter given now,
# else the installed service, else the default of a new installation. Nothing
# is read or changed here (test/api/installer.test.js runs it). $Kept is
# Get-InstalledSettings; nothing when no service is installed. Audit D4: an
# upgrade without -ReadOnly made the routers writable again, one without -Mode
# put the simulator over a real database, both without a word.
function Resolve-Settings([hashtable] $Given, $Kept, [string] $NewDataDir) {
    $keptText = 'kept from the installed service'
    $installed = ($null -ne $Kept)
    $old = $Kept
    if (-not $installed) { $old = @{} }
    $set = @{}

    $wasReadOnly = ($old['read-only'] -and $old['read-only'] -notin 'false', '0', 'f')
    if ($Given['ReadOnly'] -and $Given['AllowWrites']) { throw '-ReadOnly and -AllowWrites exclude each other.' }
    if ($Given['ReadOnly']) { $set.ReadOnly = @{ Value = $true; From = 'from -ReadOnly' } }
    elseif ($Given['AllowWrites']) { $set.ReadOnly = @{ Value = $false; From = 'from -AllowWrites' } }
    elseif ($Given['Mode'] -eq 'live' -and (-not $installed -or $old['provider'] -in $null, '', 'mock')) {
        # real routers for the first time (0.8.0): watched only, until somebody says otherwise
        $set.ReadOnly = @{ Value = $true; From = 'default for real routers; -AllowWrites lifts it' }
    }
    elseif ($installed) { $set.ReadOnly = @{ Value = [bool] $wasReadOnly; From = $keptText } }
    else { $set.ReadOnly = @{ Value = $false; From = 'default' } }
    $set.ReadOnly.Was = [bool] $wasReadOnly

    # Unset: what the server does without the flag; New: a new installation
    $newAddress = '0.0.0.0'
    if ($set.ReadOnly.Value) { $newAddress = '127.0.0.1' }
    $rows = @(
        @{ Name = 'Mode'; Flag = 'provider'; Unset = 'mock'; New = 'demo' }
        @{ Name = 'Port'; Flag = 'port'; Unset = 3000; New = 3000 }
        @{ Name = 'HttpsPort'; Flag = 'https-port'; Unset = 0; New = 0 }
        @{ Name = 'SyslogPort'; Flag = 'syslog-port'; Unset = 5514; New = 5514 }
        @{ Name = 'ListenAddress'; Flag = 'host'; Unset = '0.0.0.0'; New = $newAddress }
        @{ Name = 'SyslogListenAddress'; Flag = 'syslog-host'; Unset = ''; New = ''; Clear = 'Same' }
        @{ Name = 'AllowedHosts'; Flag = 'allowed-hosts'; Unset = ''; New = ''; Clear = 'None' }
        @{ Name = 'TrustedProxies'; Flag = 'trusted-proxies'; Unset = ''; New = ''; Clear = 'None' }
        @{ Name = 'DataDir'; Flag = 'data-dir'; Unset = $NewDataDir; New = $NewDataDir }
    )
    foreach ($r in $rows) {
        $name = $r.Name
        $was = $r.New
        $from = 'default'
        if ($name -eq 'ListenAddress' -and $set.ReadOnly.Value) { $from = 'default of a read-only installation; -ListenAddress 0.0.0.0 opens it to the network' }
        if ($installed) {
            $was = $r.Unset
            $from = $keptText
            if ($old[$r.Flag]) { $was = $old[$r.Flag] }
            if ($name -eq 'Mode') { $was = @{ mock = 'demo'; live = 'live' }[[string] $was] }
        }
        $value = $was
        if ("$($Given[$name])" -ne '') {
            $value = $Given[$name]
            $from = "from -$name"
            if ($r.Clear -and $value -eq $r.Clear) { $value = '' }
        } elseif ($name -eq 'Mode' -and -not $was) {
            throw "The installed service runs with an unknown provider '$($old['provider'])'. Pass -Mode live or -Mode demo."
        } elseif ($r.New -is [int] -and "$was" -notmatch '^[0-9]{1,5}$') {
            throw "The installed service runs with --$($r.Flag) '$was', which is no port. Pass -$name."
        }
        if ($r.New -is [int]) { $value = [int] $value }
        if ($installed -and "$value" -ne "$was") {
            $before = $was
            if ("$was" -eq '') { $before = 'not set' }
            $from += ", was $before"
        }
        $set[$name] = @{ Value = $value; From = $from }
        if ($installed) { $set[$name].Was = $was }
    }

    $https = ($set.HttpsPort.Value -gt 0)
    $set.RedirectHttp = @{ Value = [bool] ($Given['RedirectHttp'] -or ($https -and $old['http-redirect'] -eq 'true')) }
    $set.Hsts = @{ Value = [bool] ($https -and $old['hsts'] -eq 'true' -and -not $Given['NoHsts']) }
    # the demo devices: into a new demo installation, or as the service had it
    $set.SeedDemo = @{ Value = [bool] ($set.Mode.Value -eq 'demo' -and ($Given['Mode'] -or -not $installed -or $old['seed-demo'] -eq 'true')) }
    return $set
}

# The entries of the Environment value the installer has no parameter for
# (NVD_FEED=off, LOG_LEVEL, ENCRYPTION_KEY, ...): they go to the new service
# as they are. Out: those that a parameter given now overrules.
function Get-OtherEnvironment([string[]] $Environment, [hashtable] $Given, [bool] $Https) {
    foreach ($entry in $Environment) {
        if (-not $entry -or (ConvertFrom-EnvironmentEntry $entry)) { continue }
        $name = ($entry -split '=', 2)[0]
        if (-not $Https -and $name -in 'TLS_CERT_FILE', 'TLS_KEY_FILE') { continue }   # the server does not start with them
        if ($Given['RedirectHttp'] -and $name -eq 'HTTP_REDIRECT') { continue }
        $entry
    }
}

# Who, besides administrators and the owner of the files, may change what is in
# a folder (audit D58). This script runs as administrator from that folder: a
# program put there by somebody else would run with the same rights. Not with
# Get-Acl first: started from PowerShell 7 through install.cmd, Windows
# PowerShell finds the modules of the other one and cannot load it.
function Get-FolderWriter([string] $Path) {
    $wide = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-32-545' = 'Users'; 'S-1-5-4' = 'INTERACTIVE' }
    $write = [System.Security.AccessControl.FileSystemRights] 'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    try { $acl = [System.IO.Directory]::GetAccessControl($Path) }
    catch {
        try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop }
        catch { Write-Warning "Could not see who may change the files in $Path. This script runs from there as administrator: make sure only you can."; return }
    }
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    $names = foreach ($r in $rules) {
        if ($r.AccessControlType -eq 'Allow' -and $wide.ContainsKey($r.IdentityReference.Value) -and ($r.FileSystemRights -band $write)) { $wide[$r.IdentityReference.Value] }
    }
    $names | Select-Object -Unique
}
function Show-Setting([string] $Name, [string] $Text, [string] $From) {
    $note = ''
    if ($From) { $note = " ($From)" }
    Write-Host ('  {0,-9}{1}{2}' -f "$($Name):", $Text, $note)
}

# Same rule as `mayak serve --host`: an IP address literal, no zone, no port.
# [IPAddress]::TryParse alone also takes "127.1" or "1", hence the round trip.
function Test-ListenAddress([string] $Address) {
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref] $ip)) { return $false }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { return ($ip.ToString() -eq $Address) }
    return ($Address.Contains(':') -and -not $Address.Contains('%') -and -not $Address.Contains('['))
}

# --- 0. Pre-flight --------------------------------------------------------
$newExe = Join-Path $Source 'mayak.exe'
if (-not (Test-Path -LiteralPath $newExe)) {
    throw "mayak.exe not found next to install.ps1. Run the script from the unpacked folder."
}
if (-not [Environment]::Is64BitOperatingSystem) { throw '64-bit Windows is required.' }

# --- Settings: given now, else as the installed service (audit D4) ----------
# Read before step 1 deletes the service.
$given = @{}
foreach ($k in $PSBoundParameters.Keys) { $given[$k] = $PSBoundParameters[$k] }
$svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceId"
$oldSvc = Get-ItemProperty -LiteralPath $svcKey -ErrorAction SilentlyContinue
$kept = $null
$keptEnv = @()
if ($oldSvc -and $oldSvc.ImagePath) {
    if ($oldSvc.Environment) { $keptEnv = @($oldSvc.Environment) }
    if ($oldSvc.ImagePath -notmatch 'mayak-service\.exe') {   # v0.2.0 (WinSW) has them in a file of its own: not read
        $kept = Get-InstalledSettings -ImagePath ([string] $oldSvc.ImagePath) -Environment $keptEnv
    }
} elseif (Get-Service -Name $ServiceId -ErrorAction SilentlyContinue) {
    throw "The Mayak service is installed, but its settings could not be read from $svcKey. Nothing was changed."
}
$settings = Resolve-Settings -Given $given -Kept $kept -NewDataDir $DataDir
$Mode = $settings.Mode.Value
$ReadOnly = $settings.ReadOnly.Value
$Port = $settings.Port.Value
$HttpsPort = $settings.HttpsPort.Value
$RedirectHttp = $settings.RedirectHttp.Value
$SyslogPort = $settings.SyslogPort.Value
$ListenAddress = $settings.ListenAddress.Value
$SyslogListenAddress = $settings.SyslogListenAddress.Value
$AllowedHosts = $settings.AllowedHosts.Value
$TrustedProxies = $settings.TrustedProxies.Value
$DataDir = $settings.DataDir.Value
# The data folder is closed to everybody but Mayak and the administrators: not
# a whole drive, and (below) not a folder with other files in it.
if ($DataDir -match '^[A-Za-z]:[\\/]*$') { throw "-DataDir $DataDir is a whole drive: give a folder of its own, e.g. $($DataDir.Substring(0, 2))\Mayak\data. Nothing was changed." }
# as config.LogDir in the program: beside the data in the default place, else
# inside the data folder - the folder above one chosen by hand is not Mayak's
$LogDir = Join-Path $DataDir 'logs'
if ($DataDir.TrimEnd('\') -eq (Join-Path $env:ProgramData 'Mayak\data')) { $LogDir = Join-Path $env:ProgramData 'Mayak\logs' }

$otherEnv = @(Get-OtherEnvironment -Environment $keptEnv -Given $given -Https ($HttpsPort -gt 0))
$droppedEnv = @($keptEnv | Where-Object { $_ -and $otherEnv -notcontains $_ -and -not (ConvertFrom-EnvironmentEntry $_) } | ForEach-Object { ($_ -split '=', 2)[0] })

# The program folder: that of the installed service, if this installer made it
# (it leaves uninstall.ps1 there; an unpacked archive has install.ps1, too).
$dirSource = 'default'
if ($given['InstallDir']) {
    $dirSource = 'from -InstallDir'
} elseif ($kept) {
    $oldDir = Split-Path -Parent $kept['program']
    if ($oldDir -and (Test-Path -LiteralPath (Join-Path $oldDir 'uninstall.ps1')) -and -not (Test-Path -LiteralPath (Join-Path $oldDir 'install.ps1'))) {
        $InstallDir = $oldDir
        $dirSource = 'kept from the installed service'
    }
}

if ((Test-Path -LiteralPath $DataDir) -and -not (Test-Path -LiteralPath (Join-Path $DataDir 'mayak.db'))) {
    $foreign = @(Get-ChildItem -LiteralPath $DataDir -Force | Where-Object { @('logs', 'tls', '.secrets.json') -notcontains $_.Name })
    if ($foreign.Count) { throw "-DataDir $DataDir has other files in it ($($foreign[0].Name)) and no Mayak database: its rights would be changed. Give an empty folder, e.g. $(Join-Path $DataDir 'Mayak'). Nothing was changed." }
}

$FirstInstall = -not (Test-Path -LiteralPath (Join-Path $DataDir 'mayak.db'))
if (-not $FirstInstall -and -not $kept -and -not $given['Mode']) {
    throw "$DataDir has a database already, and no installed service tells how it was run. Say it: -Mode live (your routers, only watched; add -AllowWrites if they may be changed) or -Mode demo (the simulator). Nothing was changed."
}

if ($HttpsPort -eq $Port) { throw '-HttpsPort must differ from -Port.' }
if ($SyslogPort -gt 0 -and ($SyslogPort -eq $Port -or $SyslogPort -eq $HttpsPort)) { throw '-SyslogPort must differ from -Port and -HttpsPort.' }
if ($RedirectHttp -and $HttpsPort -eq 0) { throw '-RedirectHttp needs -HttpsPort (e.g. -HttpsPort 3443).' }
$Ports = @($Port)
if ($HttpsPort -gt 0) { $Ports += $HttpsPort }

# --- Listen address (attack review A2) -------------------------------------
$addressSource = $settings.ListenAddress.From
if (-not (Test-ListenAddress $ListenAddress)) {
    throw "Listen address '$ListenAddress' ($addressSource) is not an IP address. Pass -ListenAddress 127.0.0.1 (this computer only) or -ListenAddress 0.0.0.0 (every interface)."
}
$ListenIp = [System.Net.IPAddress]::Parse($ListenAddress)
$Loopback = [System.Net.IPAddress]::IsLoopback($ListenIp)
$AnyAddress = $ListenIp.Equals([System.Net.IPAddress]::Any) -or $ListenIp.Equals([System.Net.IPAddress]::IPv6Any)
# where the installer itself reaches the web UI
$probeHost = '127.0.0.1'
if (-not $AnyAddress) {
    $probeHost = $ListenAddress
    if ($ListenIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { $probeHost = "[$ListenAddress]" }
}
$probeBase = "http://$($probeHost):$Port"

# --- Syslog receiver's own address (0.6.5) -----------------------------------
$syslogAddressSource = $settings.SyslogListenAddress.From
if (-not $SyslogListenAddress) { $syslogAddressSource = 'same as the listen address' }
if ($SyslogListenAddress -and -not (Test-ListenAddress $SyslogListenAddress)) {
    throw "Syslog listen address '$SyslogListenAddress' ($syslogAddressSource) is not an IP address. Pass -SyslogListenAddress 0.0.0.0 (every interface), an address of this computer, or Same."
}
$EffectiveSyslogAddress = $ListenAddress
if ($SyslogListenAddress) { $EffectiveSyslogAddress = $SyslogListenAddress }
$SyslogLoopback = [System.Net.IPAddress]::IsLoopback([System.Net.IPAddress]::Parse($EffectiveSyslogAddress))

# --- Firewall rules of the installed service: kept, too --------------------
$oldRules = @(Get-NetFirewallRule -DisplayName 'Mayak*' -ErrorAction SilentlyContinue)
$firewallSource = ''
if ($NoFirewall) {
    $firewallSource = 'from -NoFirewall'
} elseif ($kept -and $oldRules.Count -eq 0 -and -not $OpenFirewall) {
    # no rule though something listened on the network: -NoFirewall it was
    $oldWeb = [string] $settings.ListenAddress.Was
    $oldSyslog = [string] $settings.SyslogListenAddress.Was
    if (-not $oldSyslog) { $oldSyslog = $oldWeb }
    $onNetwork = @($oldWeb)
    if ([int] $settings.SyslogPort.Was -gt 0) { $onNetwork += $oldSyslog }
    if (@($onNetwork | Where-Object { $_ -notmatch '^(127\.|::1$)' }).Count -gt 0) {
        $NoFirewall = $true
        $firewallSource = 'the installed service has none; -OpenFirewall makes them'
    }
}
if (@($oldRules | Where-Object { "$($_.Profile)" -match 'Public|Any' }).Count -gt 0) { $AllowPublicProfile = $true }

# --- What this run will do, before anything is changed ------------------------
Write-Step 'Settings'
$modeText = 'demo - the simulator, no router is contacted'
if ($Mode -eq 'live') { $modeText = 'live - polls your routers' }
Show-Setting 'Mode' $modeText $settings.Mode.From
$writesText = 'may be changed from the web UI'
if ($ReadOnly) { $writesText = 'READ-ONLY, never changed' }
Show-Setting 'Routers' $writesText $settings.ReadOnly.From
Show-Setting 'Web UI' "$($ListenAddress), TCP $Port" "address $addressSource; port $($settings.Port.From)"
$httpsText = 'off'
if ($HttpsPort -gt 0) { $httpsText = "TCP $HttpsPort" }
if ($settings.Hsts.Value) { $httpsText += ', HSTS' }
Show-Setting 'HTTPS' $httpsText $settings.HttpsPort.From
$syslogText = 'off'
if ($SyslogPort -gt 0) { $syslogText = "$($EffectiveSyslogAddress), UDP/TCP $SyslogPort" }
Show-Setting 'Syslog' $syslogText "address $syslogAddressSource; port $($settings.SyslogPort.From)"
if ($AllowedHosts) { Show-Setting 'Names' $AllowedHosts $settings.AllowedHosts.From }
if ($TrustedProxies) { Show-Setting 'Proxies' $TrustedProxies $settings.TrustedProxies.From }
if ($otherEnv.Count -gt 0) { Show-Setting 'Other' ((@($otherEnv | ForEach-Object { ($_ -split '=', 2)[0] })) -join ', ') "kept in the service's registry Environment value" }
if ($NoFirewall) { Show-Setting 'Firewall' 'no rules' $firewallSource }
Show-Setting 'Data' $DataDir $settings.DataDir.From
Show-Setting 'Program' $InstallDir $dirSource
if ($settings.ReadOnly.Was -and -not $ReadOnly) { Write-Warning 'This installation was read-only. From now on routers can be changed from the web UI.' }
if ($settings.Mode.Was -eq 'live' -and $Mode -eq 'demo') { Write-Warning 'This installation polled real routers. From now on the simulator writes made-up readings into the same database.' }

$writers = @(Get-FolderWriter $Source)
if ($writers.Count -gt 0) {
    Write-Warning "Every user of this computer ($($writers -join ', ')) can change the files in $Source, and this script runs from there as administrator. On a computer other people use, unpack the archive into a folder only you can write to and start it from there."
}

# Are the ports free? Checked before anything is changed. Our own running
# service holding one is fine - it is stopped in the next step.
$Busy = @()
foreach ($p in $Ports) {
    $Busy += @(Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue | ForEach-Object { @{ Port = "TCP $p"; ProcessId = $_.OwningProcess } })
}
if ($SyslogPort -gt 0) {
    $Busy += @(Get-NetUDPEndpoint -LocalPort $SyslogPort -ErrorAction SilentlyContinue | ForEach-Object { @{ Port = "UDP $SyslogPort"; ProcessId = $_.OwningProcess } })
    $Busy += @(Get-NetTCPConnection -State Listen -LocalPort $SyslogPort -ErrorAction SilentlyContinue | ForEach-Object { @{ Port = "TCP $SyslogPort"; ProcessId = $_.OwningProcess } })
}
foreach ($b in $Busy) {
    $owner = (Get-Process -Id $b.ProcessId -ErrorAction SilentlyContinue).ProcessName
    if ($owner -ne 'mayak') {
        throw "$($b.Port) is already used by '$owner' (PID $($b.ProcessId)). Choose another with -Port / -HttpsPort / -SyslogPort."
    }
}

# --- 1. Stop and unregister a previous installation (upgrade path) --------
$existing = Get-Service -Name $ServiceId -ErrorAction SilentlyContinue
if ($existing) {
    Write-Step 'Stopping the existing service'
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceId -Force
        (Get-Service -Name $ServiceId).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    $winsw = Join-Path $InstallDir 'mayak-service.exe'
    $installedExe = Join-Path $InstallDir 'mayak.exe'
    if (Test-Path -LiteralPath $winsw) {
        & $winsw uninstall | Out-Null                 # v0.2.0 (WinSW)
    } elseif (Test-Path -LiteralPath $installedExe) {
        & $installedExe service uninstall | Out-Null  # v0.3.0 and later
    } else {
        & sc.exe delete $ServiceId | Out-Null
    }
    for ($i = 0; $i -lt 30 -and (Get-Service -Name $ServiceId -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
    if (Get-Service -Name $ServiceId -ErrorAction SilentlyContinue) {
        throw 'The old service is still registered (marked for deletion). Close the Services console and run install again.'
    }
}

# --- 2. Files ---------------------------------------------------------------
Write-Step "Copying program files to $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
foreach ($old in @('mayak-service.exe', 'mayak-service.xml')) {   # v0.2.0 leftovers
    $p = Join-Path $InstallDir $old
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
}
Copy-Item -Force -LiteralPath $newExe -Destination $InstallDir
Copy-Item -Force -LiteralPath (Join-Path $Source 'uninstall.ps1') -Destination $InstallDir
if (Test-Path -LiteralPath (Join-Path $Source 'LICENSES')) {
    Copy-Item -Recurse -Force -LiteralPath (Join-Path $Source 'LICENSES') -Destination $InstallDir
}
# Drop the "downloaded from the internet" mark so SmartScreen does not block the service.
Get-ChildItem -LiteralPath $InstallDir -Recurse -File | Unblock-File
$exe = Join-Path $InstallDir 'mayak.exe'

# --- 3. Register and start --------------------------------------------------
# `service install` also restricts the data and log folders (SYSTEM,
# Administrators, NT SERVICE\Mayak; existing files inherit - REVIEW PKG-9).
Write-Step 'Registering the Windows service'
$provider = 'mock'
if ($Mode -eq 'live') { $provider = 'live' }
$svcArgs = @('service', 'install', '--host', $ListenAddress, '--port', "$Port", '--provider', $provider, '--data-dir', $DataDir)
if ($settings.SeedDemo.Value) { $svcArgs += '--seed-demo' }
if ($HttpsPort -gt 0) { $svcArgs += @('--https-port', "$HttpsPort") }
if ($RedirectHttp) { $svcArgs += '--http-redirect' }
if ($settings.Hsts.Value) { $svcArgs += '--hsts' }
if ($SyslogListenAddress) { $svcArgs += @('--syslog-host', $SyslogListenAddress) }
$svcArgs += @('--syslog-port', "$SyslogPort")
if ($AllowedHosts) { $svcArgs += @('--allowed-hosts', $AllowedHosts) }
if ($TrustedProxies) { $svcArgs += @('--trusted-proxies', $TrustedProxies) }
if ($ReadOnly) { $svcArgs += '--read-only' }
& $exe @svcArgs
if ($LASTEXITCODE -ne 0) { throw "Service registration failed (exit code $LASTEXITCODE)." }
if ($otherEnv.Count -gt 0) {   # read by Windows when the service starts
    New-ItemProperty -LiteralPath $svcKey -Name Environment -PropertyType MultiString -Value $otherEnv -Force | Out-Null
}

Write-Step 'Starting the service'
& $exe service start
if ($LASTEXITCODE -ne 0) { throw "The service did not start (exit code $LASTEXITCODE). Look at the logs in $LogDir" }

# --- 4. Firewall ------------------------------------------------------------
# A loopback address is unreachable from the network whatever the firewall
# says: no rule for it, and rules left by an earlier installation are removed.
# The web UI and the syslog receiver are judged apart (-SyslogListenAddress):
# the web UI on 127.0.0.1 gets no rule while the receiver on the LAN gets its
# narrowed one.
$syslogRule = ($SyslogPort -gt 0 -and -not $SyslogLoopback)
if ($Loopback -and -not $syslogRule -and -not $NoFirewall) {
    Write-Step "Listening on $ListenAddress (this computer only): no firewall rule"
    Get-NetFirewallRule -DisplayName 'Mayak*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
} elseif (-not $NoFirewall) {
    $portList = $Ports -join ', '
    # Who may send syslog (attack review A7): -SyslogFrom, else what the
    # installed rule lets in - an upgrade must not open a narrowed rule again.
    # (install.cmd hands "a,b,c" over as one string: split it here.)
    $from = @($SyslogFrom | ForEach-Object { $_ -split '[,; ]+' } | Where-Object { $_ })
    $openToAll = $from -contains 'Any'
    if ($openToAll) { $from = @() }
    if ($from.Count -eq 0 -and -not $openToAll) {
        $old = Get-NetFirewallRule -DisplayName 'Mayak syslog*' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($old) {
            $from = @(($old | Get-NetFirewallAddressFilter).RemoteAddress | Where-Object { $_ -and $_ -ne 'Any' })
        }
    }
    $webFrom = @()   # the web UI's rule narrowed by hand stays narrow, too
    $old = Get-NetFirewallRule -DisplayName 'Mayak web UI*' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($old) {
        $webFrom = @(($old | Get-NetFirewallAddressFilter).RemoteAddress | Where-Object { $_ -and $_ -ne 'Any' })
    }
    Get-NetFirewallRule -DisplayName 'Mayak*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $profiles = @('Domain', 'Private')
    if ($AllowPublicProfile) { $profiles += 'Public' }
    if ($Loopback) {
        Write-Step "Web UI on $ListenAddress (this computer only): no firewall rule for it"
    } else {
        $rule = @{ Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'; LocalPort = $Ports; Program = $exe; Profile = $profiles }
        $only = ''
        if ($webFrom.Count -gt 0) {
            $rule.RemoteAddress = $webFrom
            $only = ", only from: $($webFrom -join ', ')"
        }
        Write-Step "Allowing inbound TCP $portList in Windows Firewall$only"
        New-NetFirewallRule -DisplayName "Mayak web UI (TCP $portList)" @rule | Out-Null
    }
    if ($syslogRule) {
        $rule = @{ Direction = 'Inbound'; Action = 'Allow'; LocalPort = $SyslogPort; Program = $exe; Profile = $profiles }
        if ($from.Count -gt 0) {
            $rule.RemoteAddress = $from
            Write-Step "Allowing inbound syslog UDP/TCP $SyslogPort in Windows Firewall, only from: $($from -join ', ')"
        } else {
            Write-Step "Allowing inbound syslog UDP/TCP $SyslogPort in Windows Firewall"
        }
        foreach ($proto in @('UDP', 'TCP')) {
            New-NetFirewallRule -DisplayName "Mayak syslog ($proto $SyslogPort)" -Protocol $proto @rule | Out-Null
        }
        if ($from.Count -eq 0) {
            Write-Warning "The syslog port $SyslogPort is open to every address. Syslog has no authentication: run the installer again with -SyslogFrom ""<the routers' addresses>"" (docs\SYSLOG.md)."
        }
    }
}

# --- 5. Wait for the web UI -------------------------------------------------
Write-Step 'Waiting for the web UI'
$ok = $false
for ($i = 0; $i -lt 30 -and -not $ok; $i++) {
    try {
        $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 -Uri "$probeBase/api/health"
        $ok = ($r.StatusCode -eq 200)
    } catch { }
    if (-not $ok) { Start-Sleep -Seconds 1 }
}

Write-Host ''
if ($ok) {
    Write-Host 'Mayak is running.' -ForegroundColor Green
} else {
    Write-Warning "The service started but the web UI has not answered yet. Look at the logs in $LogDir"
}
# Only an any-address listener is reachable on every address of this computer.
$urlHosts = @($probeHost)
if ($AnyAddress) {
    $urlHosts = @('localhost') + @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        Select-Object -ExpandProperty IPAddress)
}
if ($HttpsPort -gt 0) {
    Write-Host "  Open:   https://$($urlHosts[0]):$HttpsPort"
    foreach ($u in ($urlHosts | Select-Object -Skip 1)) { Write-Host "          https://$($u):$HttpsPort" }
    try {
        $h = Invoke-RestMethod -TimeoutSec 5 -Uri "$probeBase/api/health"
        if ($h.https.selfSigned) {
            Write-Host '  HTTPS:  self-signed certificate - the browser warns once; accept it only if it shows'
        } else {
            Write-Host '  HTTPS:  your certificate from the data folder (tls\server.crt), SHA-256:'
        }
        Write-Host "          $($h.https.sha256)"
    } catch { }
} else {
    Write-Host "  Open:   http://$($urlHosts[0]):$Port"
    foreach ($u in ($urlHosts | Select-Object -Skip 1)) { Write-Host "          http://$($u):$Port" }
}
# What the operating system says the service listens on - not what was asked.
$listening = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue |
    Where-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName -eq 'mayak' } |
    ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" } | Sort-Object -Unique)
$scope = 'every interface'
if ($Loopback) { $scope = 'this computer only' } elseif (-not $AnyAddress) { $scope = 'this address only' }
Write-Host "  Listen: $ListenAddress, $scope ($addressSource)"
if ($listening.Count -gt 0) {
    Write-Host "          now listening: $($listening -join ', ')"
} else {
    Write-Warning "Nothing of mayak listens on TCP $Port yet. Check: Get-NetTCPConnection -State Listen -LocalPort $Port"
}
if ($SyslogPort -gt 0) {
    $syslogListening = @(Get-NetTCPConnection -State Listen -LocalPort $SyslogPort -ErrorAction SilentlyContinue |
        Where-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName -eq 'mayak' } |
        ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" } | Sort-Object -Unique)
    Write-Host "  Syslog: $($EffectiveSyslogAddress):$SyslogPort UDP/TCP ($syslogAddressSource)"
    if ($syslogListening.Count -gt 0) {
        Write-Host "          now listening (TCP): $($syslogListening -join ', ')"
    }
    if ($SyslogLoopback) {
        Write-Warning "The syslog receiver listens on this computer only: routers cannot reach it. Use -SyslogListenAddress 0.0.0.0 (or an address of this computer)."
    }
} else {
    Write-Host '  Syslog: off'
}
if ($droppedEnv.Count -gt 0) {   # names only: values may be secrets
    Write-Warning "Not carried over from the old service's registry Environment value: $($droppedEnv -join ', '): they do not go with the parameters given now."
}
if ($FirstInstall) { Write-Host '  Login:  admin / admin  (you will be asked to choose a new password)' }
Write-Host "  Mode:   $modeText"
Write-Host "  Routers: $writesText"
Write-Host "  Data:   $DataDir"
Write-Host "  Logs:   $LogDir"
Write-Host "  Remove: run uninstall.ps1 from $InstallDir as Administrator"
