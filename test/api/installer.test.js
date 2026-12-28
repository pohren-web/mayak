// The Windows installer (audit D4). An upgrade without parameters used to put
// the simulator over a real database, to make the routers of a read-only
// installation writable again and to switch HTTPS off, all without a word.
// Two parts: the rules on samples, and the whole script against stand-ins for
// the service, the registry, the firewall and mayak.exe - it runs without
// administrator rights and touches nothing outside a temporary folder.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const ROOT = path.join(import.meta.dirname, '..', '..');
const INSTALLER = path.join(ROOT, 'packaging', 'windows', 'install.ps1');
const windows = { skip: process.platform !== 'win32' && 'Windows PowerShell only' };
const NEW_DATA = 'C:\\ProgramData\\Mayak\\data';
const KEPT = 'kept from the installed service';

let dir;
// the long form of the path: TEMP may hold a short one (8.3 names), PowerShell lists the long
before(() => { dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'mayak-installer-'))); });
after(() => { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 }); });

function powershell(name, script, input) {
  const file = path.join(dir, `${name}.ps1`);
  const json = path.join(dir, `${name}.json`);
  fs.writeFileSync(file, script);
  fs.writeFileSync(json, JSON.stringify(input));
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file, json], { encoding: 'utf8', timeout: 120000, windowsHide: true });
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
  return JSON.parse(fs.readFileSync(`${json}.out`, 'utf8').replace(/^\uFEFF/, ''));
}

test('the PowerShell scripts are plain ASCII (Windows PowerShell 5.1 reads them in the local code page)', () => {
  for (const f of ['install.ps1', 'uninstall.ps1']) {
    const text = fs.readFileSync(path.join(ROOT, 'packaging', 'windows', f), 'latin1');
    const at = text.search(/[^\x00-\x7F]/);
    assert.equal(at, -1, `${f}: not ASCII near "${text.slice(Math.max(0, at - 40), at)}"`);
  }
});

// ---- the rules -------------------------------------------------------------

const RULES = String.raw`
param([string] $Json)
$ErrorActionPreference = 'Stop'
$errors = $null; $tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('${INSTALLER}', [ref] $tokens, [ref] $errors)
if ($errors.Count) { throw "install.ps1: $($errors[0])" }
foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
$out = @(foreach ($c in (Get-Content -Raw -LiteralPath $Json | ConvertFrom-Json)) {
    $given = @{}
    foreach ($p in $c.given.PSObject.Properties) { $given[$p.Name] = $p.Value }
    $kept = $null
    if ($c.image) { $kept = Get-InstalledSettings $c.image @($c.env) }
    try {
        $s = Resolve-Settings $given $kept '${NEW_DATA}'
        $r = @{ program = ''; env = @(Get-OtherEnvironment @($c.env) $given ($s.HttpsPort.Value -gt 0)) }
        if ($kept) { $r.program = $kept['program'] }
        foreach ($k in $s.Keys) { $r[$k] = @{ value = $s[$k].Value; from = $s[$k].From } }
        $r
    } catch { @{ error = "$_" } }
})
ConvertTo-Json -Depth 5 -InputObject $out | Set-Content -Encoding UTF8 -LiteralPath "$Json.out"
`;

const EXE = '"C:\\Program Files\\Mayak\\mayak.exe" serve';
const READ_ONLY = `${EXE} --host 127.0.0.1 --port 3000 --syslog-host 192.0.2.10 --syslog-port 5514 --provider live --read-only --data-dir C:\\ProgramData\\Mayak\\data`;
const HTTPS = `${EXE} --host 0.0.0.0 --port 8080 --https-port 3443 --syslog-port 0 --allowed-hosts mayak.example.com,.corp.example --trusted-proxies 127.0.0.1 --http-redirect --hsts --provider live --data-dir "D:\\Mayak files\\data"`;
const DEMO = `${EXE} --host 0.0.0.0 --port 3000 --syslog-port 5514 --provider mock --seed-demo --data-dir C:\\ProgramData\\Mayak\\data`;

test('an upgrade keeps every setting; what is given now wins; two things need their own word', windows, () => {
  const cases = {
    fresh: { given: {} },
    freshReadOnly: { given: { Mode: 'live', ReadOnly: true } },
    freshLive: { given: { Mode: 'live' } },
    freshLiveWrites: { given: { Mode: 'live', AllowWrites: true } },
    demoToLive: { given: { Mode: 'live' }, image: DEMO },
    demoToLiveWrites: { given: { Mode: 'live', AllowWrites: true }, image: DEMO },
    liveAgain: { given: { Mode: 'live' }, image: HTTPS },
    readOnly: { given: {}, image: READ_ONLY },
    readOnlyOtherPort: { given: { Port: 3100 }, image: READ_ONLY },
    writes: { given: { AllowWrites: true }, image: READ_ONLY },
    both: { given: { AllowWrites: true, ReadOnly: true }, image: READ_ONLY },
    toDemo: { given: { Mode: 'demo' }, image: READ_ONLY },
    https: { given: {}, image: HTTPS },
    httpsOff: { given: { HttpsPort: 0, AllowedHosts: 'None', TrustedProxies: 'None' }, image: HTTPS, env: ['TLS_CERT_FILE=D:\\c.pem', 'TLS_KEY_FILE=D:\\k.pem', 'LOG_LEVEL=debug'] },
    noHsts: { given: { NoHsts: true }, image: HTTPS },
    demo: { given: {}, image: DEMO },
    demoEmptied: { given: {}, image: DEMO.replace(' --seed-demo', '') },
    env: { given: {}, image: `${EXE} --port 3000 --provider mock`, env: ['HOST=127.0.0.1', 'PORT=8088', 'HTTPS_PORT=', 'MAYAK_PROVIDER=live', 'READ_ONLY=true', 'DATA_DIR=E:\\data', 'SYSLOG_HOST=192.0.2.11', 'NVD_FEED=off', 'HTTP_REDIRECT=false'] },
    envCannotUnlock: { given: {}, image: READ_ONLY, env: ['READ_ONLY=false'] },
    envTypo: { given: {}, image: EXE, env: ['READ_ONLY=yes'] },
    byHand: { given: {}, image: 'C:\\Mayak\\mayak.exe serve -port=8081 --provider=live --read-only=true --syslog-port=0' },
    same: { given: { SyslogListenAddress: 'Same' }, image: READ_ONLY },
    badPort: { given: {}, image: `${EXE} --port abc` },
    badProvider: { given: {}, image: `${EXE} --provider other` },
  };
  const list = powershell('rules', RULES, Object.values(cases).map((c) => ({ env: [], image: '', ...c })));
  const got = Object.fromEntries(Object.keys(cases).map((k, i) => [k, list[i]]));
  const values = (r) => Object.fromEntries(['Mode', 'ReadOnly', 'Port', 'HttpsPort', 'SyslogPort', 'ListenAddress', 'SyslogListenAddress', 'AllowedHosts', 'TrustedProxies', 'DataDir', 'RedirectHttp', 'Hsts', 'SeedDemo']
    .map((k) => { assert.ok(r[k], JSON.stringify(r)); return [k, r[k].value]; }));

  // a new installation: as before
  const fresh = { Mode: 'demo', ReadOnly: false, Port: 3000, HttpsPort: 0, SyslogPort: 5514, ListenAddress: '0.0.0.0', SyslogListenAddress: '', AllowedHosts: '', TrustedProxies: '', DataDir: NEW_DATA, RedirectHttp: false, Hsts: false, SeedDemo: true };
  assert.deepEqual(values(got.fresh), fresh);
  assert.equal(got.fresh.Mode.from, 'default');
  assert.deepEqual(values(got.freshReadOnly), { ...fresh, Mode: 'live', ReadOnly: true, ListenAddress: '127.0.0.1', SeedDemo: false });

  // queue 212: real routers for the first time are only watched, and the page is this computer's
  assert.deepEqual(values(got.freshLive), values(got.freshReadOnly));
  assert.match(got.freshLive.ReadOnly.from, /default for real routers/);
  assert.match(got.freshLive.ListenAddress.from, /-ListenAddress 0\.0\.0\.0 opens it/);
  assert.deepEqual(values(got.freshLiveWrites), { ...fresh, Mode: 'live', SeedDemo: false });
  assert.deepEqual(values(got.demoToLive), { ...fresh, Mode: 'live', ReadOnly: true, SeedDemo: false }, 'the simulator had nothing to protect; its address stays');
  assert.equal(got.demoToLiveWrites.ReadOnly.value, false);
  assert.equal(got.liveAgain.ReadOnly.value, false, 'an installation that changed routers goes on');
  assert.equal(got.liveAgain.ReadOnly.from, KEPT);

  // the finding: no parameters, and it stays live and read-only
  const readOnly = { ...fresh, Mode: 'live', ReadOnly: true, ListenAddress: '127.0.0.1', SyslogListenAddress: '192.0.2.10', SeedDemo: false };
  assert.deepEqual(values(got.readOnly), readOnly);
  for (const k of ['Mode', 'ReadOnly', 'Port', 'ListenAddress', 'SyslogListenAddress']) assert.equal(got.readOnly[k].from, KEPT, k);
  assert.deepEqual(values(got.readOnlyOtherPort), { ...readOnly, Port: 3100 });
  assert.equal(got.readOnlyOtherPort.Port.from, 'from -Port, was 3000');
  assert.deepEqual(values(got.writes), { ...readOnly, ReadOnly: false });
  assert.match(got.both.error, /exclude each other/);
  assert.deepEqual(values(got.toDemo), { ...readOnly, Mode: 'demo', SeedDemo: true });
  assert.equal(got.toDemo.Mode.from, 'from -Mode, was live');
  assert.deepEqual(values(got.envCannotUnlock), readOnly);

  // HTTPS and its friends, a folder with a space
  const https = { ...fresh, Mode: 'live', Port: 8080, HttpsPort: 3443, SyslogPort: 0, AllowedHosts: 'mayak.example.com,.corp.example', TrustedProxies: '127.0.0.1', DataDir: 'D:\\Mayak files\\data', RedirectHttp: true, Hsts: true, SeedDemo: false };
  assert.deepEqual(values(got.https), https);
  assert.equal(got.https.program, 'C:\\Program Files\\Mayak\\mayak.exe');
  assert.deepEqual(values(got.httpsOff), { ...https, HttpsPort: 0, AllowedHosts: '', TrustedProxies: '', RedirectHttp: false, Hsts: false });
  assert.deepEqual(got.httpsOff.env, ['LOG_LEVEL=debug'], 'the server does not start with a certificate and no HTTPS');
  assert.deepEqual(values(got.noHsts), { ...https, Hsts: false });

  assert.deepEqual(values(got.demo), fresh);
  assert.deepEqual(values(got.demoEmptied), { ...fresh, SeedDemo: false }, 'the demo devices are not brought back');

  // the registry Environment value wins, as in the server; the rest of it goes on as it is
  assert.deepEqual(values(got.env), { ...fresh, Mode: 'live', ReadOnly: true, Port: 8088, ListenAddress: '127.0.0.1', SyslogListenAddress: '192.0.2.11', DataDir: 'E:\\data', SeedDemo: false });
  assert.deepEqual(got.env.env, ['NVD_FEED=off', 'HTTP_REDIRECT=false']);
  assert.equal(got.envTypo.ReadOnly.value, true, 'a typo does not unlock the routers');
  assert.deepEqual(values(got.byHand), { ...fresh, Mode: 'live', ReadOnly: true, Port: 8081, SyslogPort: 0, SeedDemo: false });
  assert.equal(got.same.SyslogListenAddress.value, '');
  assert.match(got.badPort.error, /--port 'abc'.*Pass -Port/);
  assert.match(got.badProvider.error, /provider 'other'.*Pass -Mode/);
});

// ---- the whole script ------------------------------------------------------

// The script is run from a script here, so it also sees the variables of that
// one: 0.7.39 went out without `$Source = $PSScriptRoot` because the stand-in
// below had a $source of its own, and stopped on every real computer.
const VARIABLES = String.raw`
param([string] $Json)
$ErrorActionPreference = 'Stop'
$out = @(foreach ($file in (Get-Content -Raw -LiteralPath $Json | ConvertFrom-Json)) {
    $errors = $null; $tokens = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref] $tokens, [ref] $errors)
    if ($errors.Count) { throw "$($file): $($errors[0])" }
    $set = @{}
    foreach ($n in '_', 'args', 'null', 'true', 'false', 'Matches', 'PSBoundParameters', 'PSScriptRoot', 'LASTEXITCODE', 'MyInvocation', 'Error', 'input', 'PID') { $set[$n] = 1 }
    foreach ($x in $ast.FindAll({ $true }, $true)) {
        if ($x -is [System.Management.Automation.Language.ParameterAst]) { $set[$x.Name.VariablePath.UserPath] = 1 }
        elseif ($x -is [System.Management.Automation.Language.ForEachStatementAst]) { $set[$x.Variable.VariablePath.UserPath] = 1 }
        elseif ($x -is [System.Management.Automation.Language.AssignmentStatementAst]) {
            foreach ($v in $x.Left.FindAll({ $args[0] -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) { $set[$v.VariablePath.UserPath] = 1 }
        }
    }
    foreach ($v in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
        $name = $v.VariablePath.UserPath
        if (-not $v.VariablePath.IsDriveQualified -and -not $set.ContainsKey($name) -and -not (Test-Path "variable:global:$name")) { "$(Split-Path -Leaf $file):$($v.Extent.StartLineNumber) $($v.Extent.Text)" }
    }
})
ConvertTo-Json -InputObject $out | Set-Content -Encoding UTF8 -LiteralPath "$Json.out"
`;

test('every variable the scripts read is set in them', windows, () => {
  const files = ['install.ps1', 'uninstall.ps1'].map((f) => path.join(ROOT, 'packaging', 'windows', f));
  assert.deepEqual(powershell('variables', VARIABLES, files), []);
});

// Audit D20: -DataDir D:\Mayak used to put the log into D:\logs, and an
// uninstall with the data deleted that folder with everything in it.
const REMOVALS = String.raw`
param([string] $Json)
$ErrorActionPreference = 'Stop'
$work = Join-Path (Split-Path -Parent $Json) 'removals'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$text = [IO.File]::ReadAllText('${INSTALLER.replace('install.ps1', 'uninstall.ps1')}')
if ($text -notmatch '^#Requires -RunAsAdministrator') { throw 'the first line of uninstall.ps1 changed' }
$script = Join-Path $work 'uninstall-test.ps1'
[IO.File]::WriteAllText($script, $text.Substring($text.IndexOf([char] 10) + 1))
function global:Get-CimInstance { $global:Service }
function global:Get-ItemProperty { param($LiteralPath, $ErrorAction) if ($LiteralPath -notlike '*\Services\Mayak') { throw "reads $LiteralPath" }; $global:Service }
function global:Get-Service { }
function global:sc.exe { throw 'calls sc.exe' }
function global:Get-NetFirewallRule { }
function global:Remove-NetFirewallRule { process { throw 'removes a rule' } }
$out = @(foreach ($c in (Get-Content -Raw -LiteralPath $Json | ConvertFrom-Json)) {
    $home1 = Join-Path $work $c.name
    $env:ProgramFiles = Join-Path $home1 'pf'
    $env:ProgramData = Join-Path $home1 'pd'
    foreach ($f in $c.files) {
        $p = Join-Path $home1 $f
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $p) | Out-Null
        Set-Content -LiteralPath $p -Value 'x'
    }
    $global:Service = [pscustomobject] @{ PathName = $c.image.Replace('{home}', $home1); Environment = @($c.env | ForEach-Object { $_.Replace('{home}', $home1) }) }
    $failed = ''
    $given = @{ RemoveData = [bool] $c.remove }
    $screen = try { & $script @given *>&1 | Out-String -Width 400 } catch { $failed = "$_" }
    @{ name = $c.name; failed = $failed; screen = "$screen"; left = @(Get-ChildItem -Recurse -LiteralPath $home1 -Force | ForEach-Object { $_.FullName.Substring($home1.Length + 1) }) }
})
ConvertTo-Json -Depth 5 -InputObject $out | Set-Content -Encoding UTF8 -LiteralPath "$Json.out"
`;

test('D20: the uninstaller deletes the files of Mayak and nobody else\'s', windows, () => {
  const own = ['mayak.db', 'mayak.db-wal', 'mayak.db.pre-v50-20261216T100000Z.bak', '.secrets.json', 'tls\\server.key', 'geoip\\2026-12.csv', 'exports\\HQ\\gw.rsc'];
  const under = (d, list) => list.map((f) => `${d}\\${f}`);
  const [std, kept, custom, env] = powershell('removals', REMOVALS, [
    { name: 'default', remove: true, image: '"x.exe" serve --data-dir "{home}\\pd\\Mayak\\data"', env: [], files: [...under('pd\\Mayak\\data', own), 'pd\\Mayak\\logs\\mayak.log', 'pd\\Mayak\\logs\\mayak.log.1', 'pd\\Other\\x.txt'] },
    { name: 'kept', remove: false, image: '"x.exe" serve --data-dir "{home}\\pd\\Mayak\\data"', env: [], files: under('pd\\Mayak\\data', own) },
    { name: 'custom', remove: true, image: '"x.exe" serve --data-dir "{home}\\D\\My data"', env: [],
      files: [...under('D\\My data', own), 'D\\My data\\logs\\mayak.log', 'D\\My data\\accounts.xlsx', 'D\\logs\\mayak.log', 'D\\logs\\router.txt', 'D\\photo.jpg'] },
    { name: 'env', remove: true, image: '"x.exe" serve', env: ['LOG_LEVEL=debug', 'DATA_DIR={home}\\E\\data'], files: [...under('E\\data', own), 'E\\logs\\router.txt'] },
  ]);
  for (const r of [std, kept, custom, env]) assert.equal(r.failed, '', r.screen);
  assert.deepEqual(std.left.sort(), ['pd', 'pd\\Other', 'pd\\Other\\x.txt']);
  for (const f of own) assert.ok(kept.left.includes(`pd\\Mayak\\data\\${f}`), f);
  assert.deepEqual(custom.left.sort(), ['D', 'D\\My data', 'D\\My data\\accounts.xlsx', 'D\\logs', 'D\\logs\\router.txt', 'D\\photo.jpg'].sort());
  assert.match(custom.screen, /kept: .*My data/);
  assert.deepEqual(env.left.sort(), ['E', 'E\\logs', 'E\\logs\\router.txt']);
});

const RUNS = String.raw`
param([string] $Json)
$ErrorActionPreference = 'Stop'
$work = Join-Path (Split-Path -Parent $Json) 'runs'
$testArchive = Join-Path $work 'archive'
New-Item -ItemType Directory -Force -Path $testArchive | Out-Null
# a mayak.exe that only writes down how it was called
Add-Type -OutputAssembly (Join-Path $testArchive 'mayak.exe') -OutputType ConsoleApplication -TypeDefinition @'
using System; using System.IO;
static class Program { static int Main(string[] a) { File.AppendAllText(Environment.GetEnvironmentVariable("MAYAK_CALLS"), string.Join("\t", a) + "\n"); return 0; } }
'@
$text = [IO.File]::ReadAllText('${INSTALLER}')
if ($text -notmatch '^#Requires -RunAsAdministrator') { throw 'the first line of install.ps1 changed' }
[IO.File]::WriteAllText((Join-Path $testArchive 'install.ps1'), $text.Substring($text.IndexOf([char] 10) + 1))
Copy-Item -LiteralPath (Join-Path (Split-Path -Parent '${INSTALLER}') 'uninstall.ps1') -Destination $testArchive

# stand-ins: a function goes before the cmdlet of the same name
function global:Get-ItemProperty { param($LiteralPath, $ErrorAction) if ($LiteralPath -notlike '*\Services\Mayak') { throw "reads $LiteralPath" }; $global:Service }
function global:New-ItemProperty { param($LiteralPath, $Name, $PropertyType, $Value, [switch] $Force) $global:Seen.environment = @($Value) }
function global:Get-Service { param($Name, $ErrorAction) if ($global:Service -and -not ((Test-Path $env:MAYAK_CALLS) -and (Select-String -Quiet -Pattern "service\tuninstall" -LiteralPath $env:MAYAK_CALLS))) { @{ Status = 'Stopped' } } }
function global:Stop-Service { throw 'stops a service' }
function global:sc.exe { throw 'calls sc.exe' }
function global:Start-Sleep { }
# as when install.cmd is started from PowerShell 7 (found on a GitHub runner)
function global:Get-Acl { throw 'the module Microsoft.PowerShell.Security could not be loaded' }
function global:Get-NetTCPConnection { }
function global:Get-NetUDPEndpoint { }
function global:Get-NetIPAddress { }
function global:Get-NetFirewallRule { param($DisplayName, $ErrorAction) $global:Rules | Where-Object { $_.DisplayName -like $DisplayName } }
function global:Get-NetFirewallAddressFilter { process { @{ RemoteAddress = $_.RemoteAddress } } }
function global:Remove-NetFirewallRule { process { $gone = $_.DisplayName; $global:Rules = @($global:Rules | Where-Object { $_.DisplayName -ne $gone }) } }
function global:New-NetFirewallRule { param($DisplayName, $Direction, $Action, $Protocol, $LocalPort, $Program, $Profile, $RemoteAddress) $global:Rules += [pscustomobject] @{ DisplayName = $DisplayName; Profile = $Profile -join ', '; RemoteAddress = $RemoteAddress; Program = $Program } }
function global:Invoke-WebRequest { @{ StatusCode = 200 } }
function global:Invoke-RestMethod { @{ https = @{ selfSigned = $true; sha256 = 'AA' } } }

$out = @(foreach ($c in (Get-Content -Raw -LiteralPath $Json | ConvertFrom-Json)) {
    $home1 = Join-Path $work $c.name
    $env:ProgramFiles = Join-Path $home1 'pf'       # the defaults stay inside the folder, too
    $env:ProgramData = Join-Path $home1 'pd'
    $env:MAYAK_CALLS = Join-Path $home1 'calls.txt'
    $data = Join-Path $home1 $c.data
    New-Item -ItemType Directory -Force -Path $data, $env:ProgramFiles, $env:ProgramData | Out-Null
    if ($c.database) { Set-Content -LiteralPath (Join-Path $data 'mayak.db') -Value 'x' }
    $global:Seen = @{ environment = @() }
    $global:Rules = @($c.rules | Where-Object { $_ })
    $global:Service = $null
    if ($c.image) {
        $program = Join-Path $home1 'program dir'
        New-Item -ItemType Directory -Force -Path $program | Out-Null
        Copy-Item -LiteralPath (Join-Path $testArchive 'mayak.exe'), (Join-Path $testArchive 'uninstall.ps1') -Destination $program
        $global:Service = [pscustomobject] @{ ImagePath = $c.image.Replace('{program}', $program).Replace('{data}', $data); Environment = @($c.env) }
    }
    $given = @{}
    foreach ($p in $c.given.PSObject.Properties) { $given[$p.Name] = $p.Value }
    if ($c.open) { & icacls.exe $testArchive /grant '*S-1-1-0:(OI)(CI)M' | Out-Null } # audit D58
    $failed = ''
    $screen = try { & (Join-Path $testArchive 'install.ps1') @given *>&1 | Out-String -Width 400 } catch { $failed = "$_" }
    if ($c.open) { & icacls.exe $testArchive /remove '*S-1-1-0' | Out-Null }
    $calls = @()
    if (Test-Path -LiteralPath $env:MAYAK_CALLS) { $calls = @([IO.File]::ReadAllLines($env:MAYAK_CALLS)) }
    @{ name = $c.name; home = $home1; failed = $failed; screen = "$screen"; calls = $calls; rules = $global:Rules; environment = $global:Seen.environment; files = @(Get-ChildItem -Recurse -File -LiteralPath $home1 | ForEach-Object { $_.FullName.Substring($home1.Length + 1) }) }
})
ConvertTo-Json -Depth 5 -InputObject $out | Set-Content -Encoding UTF8 -LiteralPath "$Json.out"
`;

test('the whole installer: an upgrade by double click changes nothing but the program', windows, () => {
  const web = { DisplayName: 'Mayak web UI (TCP 3000)', Profile: 'Domain, Private', RemoteAddress: 'Any' };
  const syslog = ['UDP', 'TCP'].map((p) => ({ DisplayName: `Mayak syslog (${p} 5514)`, Profile: 'Domain, Private, Public', RemoteAddress: ['198.51.100.1', '198.51.100.2'] }));
  const list = powershell('runs', RUNS, [
    { name: 'upgrade', given: {}, database: true, data: 'my data\\data', env: ['HOST=127.0.0.1', 'NVD_FEED=off'], rules: syslog,
      image: '"{program}\\mayak.exe" serve --port 3100 --syslog-host 192.0.2.10 --syslog-port 5514 --provider live --read-only --data-dir "{data}"' },
    { name: 'fresh', given: {}, database: false, data: 'unused', env: [], rules: [], image: '' },
    { name: 'orphan', given: {}, database: true, data: 'pd\\Mayak\\data', env: [], rules: [], image: '' },
    { name: 'orphan-live', open: true, given: { Mode: 'live', ReadOnly: true }, database: true, data: 'pd\\Mayak\\data', env: [], rules: [], image: '' },
    { name: 'writes', given: { AllowWrites: true, ListenAddress: '0.0.0.0' }, database: true, data: 'd\\data', env: [], rules: [],
      image: '"{program}\\mayak.exe" serve --host 127.0.0.1 --port 3000 --syslog-port 0 --provider live --read-only --data-dir "{data}"' },
    { name: 'no-firewall', given: {}, database: true, data: 'd\\data', env: [], rules: [],
      image: '"{program}\\mayak.exe" serve --host 0.0.0.0 --port 3000 --syslog-port 0 --provider live --data-dir "{data}"' },
    { name: 'narrow-web', given: {}, database: true, data: 'd\\data', env: [], rules: [{ ...web, RemoteAddress: ['198.51.100.0/24'] }],
      image: '"{program}\\mayak.exe" serve --host 0.0.0.0 --port 3000 --syslog-port 0 --provider live --data-dir "{data}"' },
    { name: 'own-folder', given: { DataDir: path.join(dir, 'runs', 'own-folder', 'Mayak') }, database: false, data: 'Mayak', env: [], rules: [], image: '' },
    { name: 'foreign-folder', given: { DataDir: path.join(dir, 'runs', 'foreign-folder') }, database: false, data: 'somebody else', env: [], rules: [], image: '' },
    { name: 'whole-drive', given: { DataDir: 'Q:\\' }, database: false, data: 'unused', env: [], rules: [], image: '' },
  ]);
  const got = Object.fromEntries(list.map((r) => [r.name, r]));
  const installed = (r) => {
    assert.equal(r.failed, '', r.screen);
    assert.deepEqual(r.calls.map((c) => c.split('\t').slice(0, 2).join(' ')).filter((c) => c !== 'service uninstall'), ['service install', 'service start'], r.screen);
    return r.calls.find((c) => c.startsWith('service\tinstall')).split('\t').slice(2);
  };

  const u = got.upgrade;
  assert.deepEqual(installed(u), ['--host', '127.0.0.1', '--port', '3100', '--provider', 'live', '--data-dir', path.join(u.home, 'my data\\data'), '--syslog-host', '192.0.2.10', '--syslog-port', '5514', '--read-only']);
  assert.deepEqual(u.environment, ['NVD_FEED=off'], 'an entry without a parameter goes on');
  assert.match(u.screen, /Routers:\s+READ-ONLY, never changed \(kept from the installed service\)/);
  assert.match(u.screen, /Mode:\s+live - polls your routers \(kept from the installed service\)/);
  assert.ok(u.files.includes('program dir\\mayak.exe') && !u.files.some((f) => f.startsWith('pf\\')), 'the program stays in its folder');
  assert.deepEqual(u.rules.map((r) => [r.DisplayName, r.Profile, r.RemoteAddress]), syslog.map((r) => [r.DisplayName, r.Profile, r.RemoteAddress]), 'the firewall as it was');

  assert.deepEqual(installed(got.fresh), ['--host', '0.0.0.0', '--port', '3000', '--provider', 'mock', '--data-dir', path.join(got.fresh.home, 'pd\\Mayak\\data'), '--seed-demo', '--syslog-port', '5514']);
  assert.equal(got.fresh.rules.length, 3);

  // audit D20: the log stays in the folder that was given; a folder with other files is refused
  installed(got['own-folder']);
  assert.match(got['own-folder'].screen, /Logs:\s+.*\\own-folder\\Mayak\\logs/);
  assert.match(got.upgrade.screen, /Logs:\s+.*\\my data\\data\\logs/);
  assert.match(got.fresh.screen, /Logs:\s+.*\\pd\\Mayak\\logs/);
  assert.match(got['foreign-folder'].failed, /has other files in it .*Nothing was changed/);
  assert.match(got['whole-drive'].failed, /whole drive.*Nothing was changed/);
  for (const n of ['foreign-folder', 'whole-drive']) assert.deepEqual(got[n].calls, []);

  // a database and no service: the simulator does not go over it on its own
  assert.match(got.orphan.failed, /-Mode live .* or -Mode demo .*Nothing was changed/);
  assert.deepEqual(got.orphan.calls, []);
  assert.ok(installed(got['orphan-live']).includes('--read-only'));

  // audit D58: a folder every user can write to is told, and nothing else changes
  assert.match(got['orphan-live'].screen.replace(/\s+/g, ' '), /Every user of this computer \(Everyone\) can change the files/);
  assert.doesNotMatch(got.upgrade.screen, /can change the files/);

  const w = installed(got.writes);
  assert.ok(!w.includes('--read-only'), w.join(' '));
  assert.match(got.writes.screen, /This installation was read-only\. From now on routers can be changed/);
  assert.deepEqual(got.writes.rules.map((r) => r.DisplayName), ['Mayak web UI (TCP 3000)'], 'it listened on 127.0.0.1 before: no rule was no decision');

  installed(got['no-firewall']);
  assert.deepEqual(got['no-firewall'].rules, [], 'installed with -NoFirewall');
  assert.match(got['no-firewall'].screen, /-OpenFirewall/);
  installed(got['narrow-web']);
  assert.deepEqual(got['narrow-web'].rules.map((r) => r.RemoteAddress), [['198.51.100.0/24']]);
});
