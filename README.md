![Phrasia – offline passphrase generator and encrypted password vault for Windows](Assets/phrasia-banner.png)

Phrasia never sends your passwords or any personal data anywhere — no cloud, no accounts, no
telemetry. Everything stays on your computer. The only network request is an optional check for
new versions on GitHub, which you can turn off.

> [!WARNING]
>
> Phrasia is a personal project and has **not been independently security-audited**.
> Use it at your own risk and always keep backups of your vault.

---

## Features

**Passphrase generator**

- Built-in Slovak, Czech and English word lists, or your own `.txt` / `.zip`
- Multi-language passphrases, flexible separators, numbers and letter case
- Strength estimate and "time to crack" for every password
- Presets, recommended mode, several variants at once
- Generated passwords are hidden by default

**Updates**
- Checks GitHub for a newer release at startup (can be turned off in Settings)
- One click on **Update** downloads the new version (a small delta when possible) and restarts
  into it. Nothing is downloaded or installed without the user clicking.
- Two update channels: **Stable** (published releases) and **Nightly** (automatic build of the latest
  changes, may contain bugs) – switch in Settings › Updates & logs

**Look & feel**

- Built-in user guide (Help button or F1) with search – F1 opens the topic for the current screen
- Light and dark theme - follows the Windows app mode by default, or pick one in Settings
- One Settings window (Ctrl+,) for everything: auto-lock, clipboard clearing, lock on minimize, screen-capture
  protection, generator privacy, password-health limits (weak / old), automatic vault backups, startup tab,
  search in notes, theme, update check and logging

**Password vault**

- Entries with title, username, password, URL and notes
- Password health report (reused, weak and old passwords)
- Secure clipboard that clears itself, auto-lock, optional screen-capture protection
- Strong master password suggestions and mouse-movement randomness for critical operations
- Backups, header backups and VeraCrypt-style header check / restore
- Automatic backups of the encrypted vault (daily or after every change, keeps the newest N copies, any folder)
- File checksum that reveals when the vault was changed, damaged or replaced outside Phrasia
- Import from KeePass: `.kdbx` databases (KDBX 3.1 / 4.x, AES-KDF / Argon2, AES-256 / ChaCha20, password and/or key file)
  and KeePass XML exports – decrypted only in memory, the KeePass file is never changed
- Encrypted export of all, the shown or the selected items to a portable `.phrx` file (own export password,
  Argon2id + ChaCha20-Poly1305, not bound to the PC) – import it into Phrasia on any computer
- Unencrypted CSV export (generic, Bitwarden, Chrome / Edge / Firefox) only for moving to another password manager –
  needs the master password and an explicit confirmation, warns about cloud-synced folders and securely deletes the file
- Import CSV exports of KeePassXC, Bitwarden, Proton Pass, 1Password, Chrome / Edge and Firefox, with an option to
  securely delete the plain-text export afterwards

## Security in short

- Modern, well-known cryptography: **Argon2id** key derivation and authenticated encryption
(**AES-256-GCM** and **ChaCha20-Poly1305**)
- A secret **PIM** in addition to the master password
- The vault is **bound to your PC and Windows account**
- Sensitive data in memory is protected and wiped after use

> [!NOTE]
>
> Your real protection is a **strong master password and PIM** – use **Suggest a strong password**
> if you are unsure.

> [!CAUTION]
>
> No software can protect you from malware running on an already compromised computer.
> Unlock your vault only on a computer you trust.

## Moving to another PC

> [!IMPORTANT]
>
> Right after creating a vault, use **Export device key…** and keep the file somewhere safe.
> Without it, the vault **cannot be opened** on another computer or after reinstalling Windows.

> [!CAUTION]
>
> If you forget your master password or PIM, the vault **cannot be recovered** – there is no
> back door and no reset.

---

## Download

Get the latest release from [Releases](../../releases) — no .NET runtime needed either way:

- `Phrasia-win-Setup.exe` – installs per user (no admin rights) into `%LocalAppData%\Phrasia`
  and can update itself in place.
- `Phrasia-win-Portable.zip` – no installation: extract it anywhere and run `Phrasia.exe`.
  It updates itself in place as well.

The vault, settings and logs live in your user profile, so both share them.

> [!NOTE]
>
> The executable is not code-signed, so Windows SmartScreen may warn about it
> (**More info → Run anyway**).

> [!TIP]
>
> Verify the download by comparing its SHA-256 checksum with the one published in the release:
> `Get-FileHash .\Phrasia-win-Setup.exe -Algorithm SHA256`

## Requirements

- Windows 10 (1607+) or Windows 11, x64
- To build from source: [.NET SDK](https://dotnet.microsoft.com/download) 8.0 or newer

## Building

```powershell
dotnet publish Phrasia.Wpf.csproj -c Release -p:PublishProfile=FolderProfile
```

> [!TIP]
>
> The executable is created in `bin\Release\net8.0-windows\publish\win-x64\Phrasia.exe`.
> The first build downloads the .NET runtime packs from NuGet, so it needs an internet connection.

Release packages (installer, portable zip and update packages) are built with
[Velopack](https://velopack.io):

```powershell
./tools/release.ps1            # output in Releases\
./tools/release.ps1 -Upload    # also creates a draft GitHub release (needs $env:GITHUB_TOKEN)
```

Nightly builds are made by GitHub Actions (`.github/workflows/nightly.yml`) every night with new commits on
`production`: version `<next patch>-nightly.<date>.<run>`, Velopack channel `nightly`, published as a GitHub
pre-release (only the last 10 are kept). Stable releases stay as before: push a tag `v<Version>`.

---

## License

Copyright (C) 2026 Lukáš "LUKI" Maár

This program is free software: you can redistribute it and/or modify it under the terms of the
**GNU General Public License v3.0** as published by the Free Software Foundation.
It is distributed in the hope that it will be useful, but **WITHOUT ANY WARRANTY**; without even the
implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE).

Third-party libraries and word lists are listed with their licenses in
[Resources/LICENSES.txt](Resources/LICENSES.txt).

## Support

If Phrasia is useful to you, you can support its development on [Ko-fi](https://ko-fi.com/lukicsla). ☕
