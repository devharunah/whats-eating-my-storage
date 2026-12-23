# Storage viewer

**Find out what's eating your storage.** Windows tells you "Videos: 80 GB". Storage viewer tells you which folder, which app and which files.

![The overview, listing the biggest folders and kinds of data](site/public/shots/overview-light.png)

*Screenshots show made-up data.*

## Download
Get `storage-viewer.exe` from the [latest release](https://github.com/devharunah/whats-eating-my-storage/releases/latest). It needs 64-bit Windows 10 or 11, and there is nothing to install: open it and it appears in your browser.

The app is not code-signed yet, so Windows may warn about an unknown publisher. Before opening it, you can compare its checksum with the one on the release page:

```powershell
Get-FileHash .\storage-viewer.exe
```

If Windows or your antivirus reports it as **malware**, do not override the warning. Please [open an issue](https://github.com/devharunah/whats-eating-my-storage/issues).

## What it answers
| Screen | Question |
|---|---|
| Overview | How full is the drive, and what are the biggest folders and kinds of data? |
| Folders | What is inside this folder, largest first? |
| Largest files | Which videos, archives or other files are biggest, and where are they? |
| Apps | How much does each program use, including its data folders? |
| Worth reviewing | Where is space often recoverable, and what happens if I remove it? |
| Security check | Is anything on this computer behaving like malware? |

## Removing things
Tick items, choose **Review and recycle**, check the list, then confirm.

- Items go to the Recycle Bin. The space comes back only when you empty it.
- Items too big for the bin are refused, because Windows would delete them permanently.
- Windows, installed programs, virtual disks and your main profile folders are refused.

## Security check
Looks for programs that start on their own while unsigned, hidden or posing as Windows, for quiet Windows tools using a lot of processor time, and for gaps in Microsoft Defender.

It is **not an antivirus**. It can miss malware and can flag harmless programs. It never removes anything itself, though **Scan with Defender** passes a file to Microsoft Defender, which may.

## Good to know
- **Private:** everything stays on your computer. See [SECURITY.md](SECURITY.md) for exactly what it reads.
- **Scan time** depends on the number of files. A drive with 7.5 million files took about four and a half minutes, and the app used about 800 MB of memory while open.
- **Closing it:** press **Quit**, or it closes about 10 minutes after you close the page.
- **Shared files:** a file that exists at several paths (a hard link, common with pnpm) is counted once and marked "shared" elsewhere.
- **App sizes** marked "matched by name" are a guess.
- The last scan is saved in `%LOCALAPPDATA%\StorageViewer`.

## Build it yourself
Needs Windows, Node.js and Go 1.25 or newer.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

| Path | What it is |
|---|---|
| `main.go`, `internal/` | The Go program: scanner, safety rules and local server |
| `web/` | The app's React screens. `npm run demo` runs them with made-up data |
| `site/` | The Next.js download site |

Run `go test ./...` after a build. The tests create small folders in your profile and remove them. One is recycled and taken back out of the bin.

To release, push a tag such as `v0.1.0`. GitHub builds the app and leaves a draft release to test and publish.

## Licence
[MIT](LICENSE)
