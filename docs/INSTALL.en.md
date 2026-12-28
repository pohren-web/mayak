# Installing Mayak

[Русский](INSTALL.md) (longer)

One program, `mayak` (`mayak.exe`), is the server, the database (SQLite) and the
web interface. Nothing else has to be installed. Archives for Windows, Linux and
macOS, x64 and ARM64, are attached to each
[release](https://github.com/pohren-web/mayak/releases/latest) with `SHA256SUMS.txt`.

Two modes:

- `mock` (`demo` in the Windows installer), the default: a simulator, no router is contacted;
- `live`: your routers, over SSH, REST or SNMP.

## Windows

1. Unpack `Mayak-<version>-windows-amd64.zip` into a folder other users cannot write to.
2. Open a command prompt **as administrator** in that folder:

   ```
   install.cmd -Mode live
   ```

3. Open <http://localhost:3000>, sign in as `admin` / `admin`, choose a password.

The service `Mayak` starts with Windows under its own account (`NT SERVICE\Mayak`).
The data are in `C:\ProgramData\Mayak\data`, closed to ordinary users.

**Defaults for real routers** (`-Mode live` on a new installation, or over a demo one):

- **Read-only.** The server refuses every change to a router. To lift it later:
  `install.cmd -AllowWrites`.
- **This computer only.** A new installation listens on `127.0.0.1`. To open it
  from other computers: `install.cmd -ListenAddress 0.0.0.0`. Change the `admin`
  password first, and better turn HTTPS on.

Running `install.cmd` again keeps what you do not name. Before it changes
anything it prints every setting and where it comes from.

| Parameter | What it does |
|---|---|
| `-Port 8080` | port of the web interface (3000) |
| `-HttpsPort 3443` | HTTPS, with a self-signed certificate or your own |
| `-ListenAddress 0.0.0.0` | the address to listen on |
| `-SyslogListenAddress 0.0.0.0` | the same for the routers' logs, when the web interface stays on `127.0.0.1` |
| `-SyslogFrom "203.0.113.5,198.51.100.0/24"` | who may send logs, in the firewall rule |
| `-SyslogPort 0` | no log receiver (5514) |
| `-DataDir`, `-InstallDir` | other folders |
| `-NoFirewall` | leave Windows Firewall alone |

All of them: `Get-Help .\install.ps1 -Full`. To remove Mayak, run
`C:\Program Files\Mayak\uninstall.ps1` as administrator.

The program is not signed yet. SmartScreen may say "Windows protected your PC":
compare the archive with `SHA256SUMS.txt`, then More info → Run anyway.

```powershell
Get-FileHash .\Mayak-<version>-windows-amd64.zip
```

## Linux (systemd)

```bash
sudo install -m 755 mayak /usr/local/bin/mayak
sudo mayak service install --provider live --read-only --host 127.0.0.1
sudo mayak service start
```

It runs as its own user `mayak`, keeps its data in `/var/lib/mayak` and may write
nowhere else. The log: `journalctl -u mayak`. Leave `--host` out to listen on every
interface; leave `--read-only` out to allow changes. To change a flag, run
`service stop`, `service uninstall` (the data stay) and `service install` again.

## macOS (launchd)

The same commands. The data are in `/Library/Application Support/Mayak/data`, the
log is `/Library/Logs/Mayak/mayak.log`. This has not been tried on a real Mac yet:
please tell us how it went.

## Docker

```bash
docker run -d --name mayak --restart unless-stopped \
  -p 127.0.0.1:3000:3000 -v mayak-data:/data \
  -e MAYAK_PROVIDER=live -e READ_ONLY=true \
  ghcr.io/pohren-web/mayak:latest
```

- `-p 3000:3000` opens it to the network: change the `admin` password first.
- If you open it by a host name, add `-e ALLOWED_HOSTS=<that name>`; an IP
  address and `localhost` always work.
- The routers' logs need the sender's address. On Linux use `--network host`
  instead of `-p`; Docker Desktop hides the address, so run Mayak natively there.
- Back up the volume whole. Without `/data/.secrets.json` the stored passwords
  of the routers cannot be read.

The image is for amd64 and arm64. To build it yourself: `docker compose up -d --build`.

## An account on the routers

Give Mayak its own account that can only read. In the terminal of the router, with
your password and the address of the Mayak server in place of `192.0.2.10`:

```
/user group add name=mayak-ro policy=ssh,read,test,api,rest-api,web
/user add name=mayak-ro group=mayak-ro address=192.0.2.10/32 password=CHANGE-ME
```

Never give it `sensitive`: without it RouterOS leaves passwords and keys out of the
backups. SSH is the method to choose; it needs nothing but port 22 open to Mayak.

Then in Mayak: **Sites** → add a site, **Devices** → **Add Device**. The form can make
the password and the commands for you. Begin with one router.

## Allowing changes

Tested on virtual routers only; begin with a router you can reach by hand.

1. Lift read-only: `install.cmd -AllowWrites`, or start without `--read-only` / `READ_ONLY`.
2. Make a second account with `write` and store it as the account for changes of the device.
3. **Devices → Writing to routers**: tick one router. None is ticked at first.

## HTTPS

`-HttpsPort 3443`, `--https-port 3443` or `HTTPS_PORT=3443`. Plain HTTP then
redirects to it. Your own certificate: `server.crt` and `server.key` in the folder
`tls` of the data folder. Otherwise a self-signed one is made; accept it only when its
fingerprint is the one the installer and the server's log print.

## What Mayak asks on the internet

Nothing about you or your routers is sent. Each can be turned off in Settings:
RouterOS versions (`upgrade.mikrotik.com`), vulnerabilities (`services.nvd.nist.gov`),
countries of addresses (`download.db-ip.com`), new versions of Mayak (`api.github.com`).

## Updating

Make a copy first (below), read the section of the new version in `CHANGELOG.md`,
then:

- Windows: unpack the new archive, run its `install.cmd`;
- Linux, macOS: stop the service, replace `/usr/local/bin/mayak`, start it;
- Docker: `docker pull ghcr.io/pohren-web/mayak:latest`, remove the container, run it again
  with the same volume.

The database is brought up to date at the start; a copy of the old one is left beside it.
An older version does not open a newer database.

## Backing Mayak up

**Backups → Full copy…** makes one file with the database and the key, sealed with a
password of your choice. **Restore…** on the same page puts it back, also on a new
computer. Nobody can open the file without the password: keep it somewhere safe.

A plain copy of the data folder does as well while Mayak is stopped; it must
include `.secrets.json`.

## When something is wrong

- **Forgot the `admin` password**: `mayak reset-admin` as administrator or root
  (Docker: `docker exec mayak mayak reset-admin`).
- **The page answers 421**: the name it was opened by is not known; add it to
  `-AllowedHosts`, `--allowed-hosts` or `ALLOWED_HOSTS`.
- **The server does not start** and names a setting: its value is wrong.
- **Windows log**: `C:\ProgramData\Mayak\logs\mayak.log`.
