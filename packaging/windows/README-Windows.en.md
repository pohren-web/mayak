# Mayak for Windows

One file, `mayak.exe`: the server, the database and the web interface. Windows 10/11
or Windows Server 2016 and newer. Nothing else is needed.

## Try it (no installation, no administrator)

Run `start-portable.cmd`, open http://localhost:3000, sign in as `admin` / `admin`.
A simulator with made-up devices: no router is contacted. Closing the window stops it.

## Install it as a service

As administrator, in this folder:

```
install.cmd -Mode live
```

For your routers a new installation is read-only and opens on this computer only:

- other computers may open it: `install.cmd -ListenAddress 0.0.0.0`
- routers may be changed: `install.cmd -AllowWrites`

Running `install.cmd` of a newer version updates Mayak and keeps the settings.
Every parameter: `Get-Help .\install.ps1 -Full`. To remove it, run
`C:\Program Files\Mayak\uninstall.ps1` as administrator.

`mayak.exe` is not signed yet: SmartScreen may warn. Compare the archive with
`SHA256SUMS.txt` of the release first.

The whole guide: https://github.com/pohren-web/mayak/blob/main/docs/INSTALL.en.md
