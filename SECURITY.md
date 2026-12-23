# Security

## Reporting a problem
Please report security problems privately: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for them.

Only the latest release is supported.

## What the app can access
- **Reads** the names, sizes and dates of files on the Windows drive. It does not read their contents.
- **Security check** also reads startup entries, running programs, network connections, file signatures and Microsoft Defender's status.
- **Moves** items to the Recycle Bin, only after you review and confirm them.
- **Sends nothing** over the internet. It has no accounts, analytics or update check.

## How it protects itself
- The page is served on `127.0.0.1` only. Every request needs a random key made for that run, and requests from other websites are refused.
- Administrator rights are used only to read, in a separate helper that accepts no requests and then closes.
- Windows, installed programs, virtual disks and profile folders cannot be recycled.

## Checking a download
Releases are built by GitHub from this repository, never on a personal computer. With the [GitHub CLI](https://cli.github.com):

```
gh attestation verify storage-viewer.exe --repo devharunah/whats-eating-my-storage
```
