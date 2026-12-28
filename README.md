# Mayak

**English** · [Русский](README.ru.md)

A self-hosted manager for a fleet of MikroTik routers (RouterOS 7): monitoring,
backups, logs, a map of the network, security signals and changes with a safety
stop. One program with the web interface and the database inside; it runs
natively on Windows, Linux and macOS, or in Docker.

- **No device limit, no licence checks, no telemetry.** Free software, AGPL-3.0.
- **Nothing on your routers is changed until you say so.** A new installation
  for real routers on Windows only watches; everywhere no router may be written
  to before an administrator ticks it.
- The interface is in English, Russian and Ukrainian.

![The dashboard with the demo fleet](docs/img/dashboard.png)

> **This is a beta.** Monitoring, backups and logs run every day on a real fleet.
> Changes to routers have been tested on a virtual router (CHR) only: treat them
> as experimental and try them on one unimportant router first. See
> [What is not proven yet](#what-is-not-proven-yet).

Mayak is an independent project. It is not affiliated with or endorsed by MikroTik.
MikroTik and RouterOS are trademarks of SIA Mikrotīkls.

## Try it in a minute

No router is contacted: a simulator and a dozen made-up devices.

**Windows** — download `Mayak-<version>-windows-amd64.zip` from
[Releases](https://github.com/pohren-web/mayak/releases/latest), unpack it, run
`start-portable.cmd`.

**Linux, macOS** — download the archive for your system, unpack it, then:

```bash
./mayak serve --seed-demo --data-dir ./data
```

**Docker**

```bash
docker run --rm -p 127.0.0.1:3000:3000 -e SEED_DEMO=true ghcr.io/pohren-web/mayak:latest
```

Open <http://localhost:3000> and sign in as `admin` / `admin`. You are asked for
a new password at once.

## Install it for your routers

[docs/INSTALL.en.md](docs/INSTALL.en.md) — a Windows service, systemd, launchd or
Docker, HTTPS, the account on the routers, updating and backing up. In short, on
Windows (as administrator):

```
install.cmd -Mode live
```

The programs are not signed yet, so Windows may show a SmartScreen warning.
Compare the archive with `SHA256SUMS.txt` of the release.

## What it does

**Watching.** Status, CPU, memory, temperature, voltage, traffic per port with
history; SSH (one lasting session per router), REST or SNMP; Wi-Fi and CAPsMAN,
LTE, PoE, SFP, WireGuard, IPsec, BGP, OSPF; quality of the uplinks; availability
by day and month.

**The network.** A map with what is connected to which port, layers for VLAN,
Wi-Fi and health, export to PNG, SVG and draw.io; where a MAC, an address or a
name is; a search for devices not in Mayak yet.

![The map of sites and tunnels](docs/img/map.png)

**Backups.** Scheduled `/export` with a read-only account, a check that each is
complete, comparison by command, search over all configurations, a reference
configuration, a guide to putting a router back.

**Logs.** A syslog receiver (UDP and TCP) with live view, filters and export.

**Security.** RouterOS vulnerabilities (NVD) for the version of each router,
missing patches, services open to the internet, outdated VPN, login attacks over
the whole fleet, advice for each router with the command to copy.

**Changes** (experimental). Commands on many routers one after another with a
safety stop, templates, RouterOS upgrades with a backup first, WireGuard clients.
Each needs a role, a confirmation and a ticked router, and goes to the activity log.

**Around it.** Roles and access by site, two-factor sign-in and passkeys, API
keys, webhooks (JSON, ntfy, Discord), Prometheus, Zabbix, OpenAPI, a read-only
MCP endpoint, a page for the phone.

## What is not proven yet

- Changes to routers: tested on RouterOS 7 in a virtual machine, not on hardware.
  RouterBOARD firmware is not upgraded.
- macOS: the program is built and its service unit tested, but it has not been run on a Mac.
- LTE, SFP and some Wi-Fi readings: written from MikroTik's documentation and
  not yet compared with every kind of device.
- RouterOS 6 is not supported.

If something reads wrong on your router, please
[open an issue](https://github.com/pohren-web/mayak/issues/new/choose).

## Documentation

In English: [installation](docs/INSTALL.en.md), [requirements and their
state](docs/SPEC.md), [decisions](docs/adr/), [security](SECURITY.md#in-english).
The other guides are in Russian for now: they are listed in
[README.ru.md](README.ru.md#документация). Translations are welcome.

## Building

Go (the version is in `go.mod`) and, for the tests, Node.js 22 or newer.

```bash
npm ci
npm start         # http://localhost:3000, admin / admin, the simulator
npm test          # build, Go tests, the API suite
npm run build     # dist/: archives for six platforms
```

How to take part: [CONTRIBUTING.md](CONTRIBUTING.md#in-english).

## Licence

Copyright (C) 2026 the authors of Mayak. GNU Affero General Public License,
version 3 only ([LICENSE](LICENSE)). You may use, study, change and share it.
Whoever changes Mayak and passes it on, or lets others use it over a network,
offers them the source of the changes under the same licence. No warranty.
Third-party parts: `LICENSES/THIRD-PARTY-NOTICES.txt` in each archive.
