# transferit-up

Upload files and folders to [transfer.it](https://transfer.it) from PowerShell. Nothing to install: it's a single script with the crypto and WebSocket upload in embedded C#, compiled in memory on first run.

Works in Windows PowerShell 5.1 (.NET Framework 4.7.2+) and PowerShell 7+.

```powershell
.\transferit-up.ps1 .\video.mkv
.\transferit-up.ps1 "D:\My Show\Season 1" -Expiry 7d -Password hunter2 -Sender you@example.com
Get-ChildItem *.mkv | .\transferit-up.ps1 -Expiry 30d -MaxDownloads 10
.\transferit-up.ps1 .\file.zip -Recipient alice@x.com,bob@x.com -Message "Here you go"
```

Each path becomes its own transfer; the links are printed and copied to the clipboard.

| Option | |
|---|---|
| `-Expiry` | `30m`, `2h`, `7d`, `1w`, `1y`, `1y6m3d` (`m` = minutes). Omit for no expiry |
| `-Password` | Password-protect the transfer |
| `-Title` / `-Message` | Shown on the transfer page |
| `-Sender` | Sender email, defaults to `$env:TRANSFERIT_SENDER`. Required with `-Expiry`, `-Password`, `-Message`, `-Recipient` |
| `-Recipient` | Email the link to these addresses |
| `-MaxDownloads` | Disable the link after N downloads |
| `-NotifyExpiry` | Email the sender before it expires |
| `-Concurrency` | Parallel WebSocket connections per file (default 8, max 32) |
| `-NoClipboard` | Don't touch the clipboard |

Protocol ported from [transferit-py](https://github.com/viperadnan-git/transferit-py), which reverse-engineered the transfer.it web client. Unofficial — if MEGA changes the web client this can break.

`test/` holds a mock MEGA backend that decrypts and verifies every upload; CI runs it plus a real round-trip upload/download under both Windows PowerShell 5.1 and PowerShell 7.
