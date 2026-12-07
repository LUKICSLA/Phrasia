namespace Phrasia;

/// <summary>One help topic: id (for links and F1 context), title, Segoe MDL2 icon and Markdown text</summary>
internal sealed record HelpTopic(string Id, string Title, string Icon, string Markdown);

/// <summary>The built-in user guide (Help window, F1)</summary>
internal static class HelpContent
{
    public static readonly IReadOnlyList<HelpTopic> Topics =
    [
        new("welcome", "Welcome", "\uE80F", """
# Welcome to Phrasia

Phrasia does two things: it **generates strong passphrases** that are easy to remember, and it keeps your passwords in an **encrypted vault** on your computer.

Everything stays on this PC. Phrasia never sends your passwords or any personal data anywhere – no cloud, no account, no tracking. The only network request is the optional update check.

## Quick start

1. On the **Generator** tab, press **Generate** (or Enter) to get a new passphrase. **Copy** puts it on the clipboard.
2. Open the **Vault** tab and create your vault: choose a master password and a PIM. Use **Suggest a strong password** if you are unsure. See [Creating your vault](topic:first-vault).
3. Right after creating it, click **Export device key…** and keep the file somewhere safe – it is needed to open the vault on another PC or after reinstalling Windows. See [Moving to another PC](topic:moving).
4. Add your logins with **New item**, or bring them over from KeePass or another manager with **Import (.phrx, KeePass, CSV)…**. See [Import and export](topic:import-export).
5. Run **Analyze** from time to time to find weak, reused and old passwords. See [Password health](topic:health).

> [!IMPORTANT]
> If you forget your master password or PIM, the vault **cannot be recovered** – there is no back door and no reset. Not even the author of Phrasia can open it.

## Where to find things

- **Settings** (top right, or Ctrl+,) – auto-lock, clipboard, backups, password health, theme, updates. See [Settings](topic:settings).
- **Help** (top right, or F1) – this guide. F1 opens the topic for the screen you are on.
- **Logs** and **About** – at the bottom of the window.
"""),

        new("generator", "Passphrase generator", "\uE8AC", """
# Passphrase generator

A passphrase is a few random words joined together, for example `Tiger.MOST.hladko7.Rieka`. It is much easier to remember and type than `x7#Kq!2m`, and with enough words it is far stronger.

## Generating and copying

- **Generate** (or Enter) creates a new passphrase with the current settings.
- **Copy** (or Ctrl+C on the Generator tab) copies it. The clipboard is cleared automatically after the time set in [Settings](topic:settings#security) (20 seconds by default), and copied passwords never go to the Windows clipboard history (Win+V) or the cloud clipboard.
- Generated passwords are **hidden** by default. Turn on **Show** to see them, or enable *Reveal on hover* in Settings › Privacy. Copy works even while they are hidden.
- **More variants** shows several alternatives at once. Double-click a variant to copy it.
- **Save to vault** opens a new vault item with this password filled in (unlocking the vault first if needed).
- **Time to crack…** shows how long the password would resist different kinds of attacks. See [How strong is my password?](topic:strength).

For your privacy, generated passwords disappear when the window is minimized, when Windows locks or sleeps, and after a few minutes without activity (Settings › Privacy).

## Recommended mode

**Recommended mode** sets the strongest options with one click: the largest word pool (Slovak + Czech + English), enough words for at least 100 bits of strength, and the options locked. Turn it off to change anything yourself.

## Word options

- **Word list** – Slovak, English (EFF), Czech, or mixes of them. Bigger lists give more strength per word. *SK + CZ + EN – one of each* puts one word from every language in each password. **Custom…** loads your own list (.txt with one word per line, or a .zip of such files).
- **Number of words** – 1 to 12. Every extra word multiplies the number of possible passwords. Use at least 4, better 5 or more.
- **Min. / Max. length** – the length of each word.
- **Strip diacritics** – turns *č* into *c*, *á* into *a*. Recommended: some websites and keyboards struggle with accented letters.
- **No repeated words** – the same word never appears twice in one password.

## Format

- **Letter case** – random, capitalized, lowercase, uppercase or alternating.
- **Word separator** – period, hyphen, underscore, comma, space, none, random digits, random symbols, a mix, or your own (**Custom…**, may be longer than one character).
- **Allowed symbols** – which symbols random separators may use (some sites accept only a few).
- **Numbers** – after one random word, after every word, at the end, or none; **Number of digits** sets how long the number is.
- **Extra randomness** – a random symbol between words, the number on a random side, and one random character inside a word. Harder to type, harder to crack.

## Presets

Save your favourite combination under a name with the save button next to *Presets*, load it from the list, or delete it. Phrasia also remembers the last settings you used.
"""),

        new("strength", "How strong is my password?", "\uE9D9", """
# How strong is my password?

Phrasia measures strength in **bits**. Each bit doubles the number of guesses an attacker needs on average: 60 bits means about 2⁶⁰ ≈ 10¹⁸ possibilities.

The estimate is honest: it assumes the attacker knows exactly how Phrasia builds passwords – which word list, how many words, which separators. Only the random choices count.

## What to aim for

| Use | Strength |
|---|---|
| Normal website accounts | 60+ bits (e.g. 4–5 words from a large list) |
| Critical accounts – e-mail, bank, work | 75+ bits (5–6 words) |
| Your Phrasia master password | at least 70 bits and 21 characters (required) |

You can change the limits for "weak" passwords in [Settings › Password health](topic:settings#password-health).

## Time to crack

**Time to crack…** shows the average time for several scenarios, from a website that blocks repeated guesses to an offline attack on a leaked database with fast hashing and many graphics cards. A password that is safe online may still fall quickly offline if the website stored it badly – that is why longer is better.

> [!TIP]
> Never reuse a password. If one website leaks it, every other account with the same password is open. Phrasia's [Analyze](topic:health) finds reused passwords for you.
"""),

        new("first-vault", "Creating your vault", "\uE72E", """
# Creating your vault

Open the **Vault** tab. The first time, Phrasia asks you to create the vault.

## Master password

The master password unlocks everything, so it has to be strong:

- at least **21 characters** and about **70 bits** of strength – the strength hint under the field turns green when it is good enough,
- (these requirements can be turned off in [Settings › Advanced](topic:settings#advanced) after explicit consent – not recommended),
- **Suggest a strong password** creates one (5 random words + digits, about 90 bits). Memorize it, or write it on paper and keep it somewhere safe.

Once you have typed the PIM, the hint also shows how long guessing the password offline would take, calculated from the real Argon2id speed of this PC.

## PIM

The **PIM** (Personal Iterations Multiplier, as in VeraCrypt) is a number from **1 to 100** that you must remember like a second password. It is never stored anywhere. A higher PIM makes every unlock slower – and every guess of an attacker slower too.

You will need both the master password and the PIM every time you unlock. You can change the PIM later with **Change password / PIM…** in the unlocked vault.

## Bound to this computer

The vault is **bound to this PC and your Windows account**: even with the correct password and PIM it will not open anywhere else. This protects you if someone copies the vault file.

> [!IMPORTANT]
> Right after creating the vault, use **Export device key…** (in the unlocked vault) and keep the file safe – on a USB stick, with your other important documents. Together with your master password and PIM it is the only way to open the vault on a new PC or after reinstalling Windows. See [Moving to another PC](topic:moving).

## Mouse randomness

For critical steps (creating the vault, changing the master password, tuning, exporting) Phrasia asks you to **move the mouse** for a moment. The movement is mixed into the Windows random generator – it never replaces it – so the vault's keys are random even on a computer with a weak random source.

## Unlock time

Phrasia measures this computer and chooses the strongest Argon2id settings that unlock in about **1 second**. You can make unlocking slower but stronger later with **Tune to this PC…** (1–10 seconds).
"""),

        new("unlocking", "Unlocking and locking", "\uE785", """
# Unlocking and locking

## Unlocking

Enter your master password and your PIM, then press **Unlock** (or Enter). Leave the PIM empty only if your vault has none (very old vaults).

## Wrong attempts

To stop someone from guessing, Phrasia makes you wait after wrong attempts:

- the first wrong attempt has no wait,
- then 30 seconds, and every further wrong attempt **triples** the wait (up to 7 days),
- the wait only counts down while Phrasia is running, and tampering with the attempt record adds a penalty.

The counter resets after a successful unlock.

## Locking

The vault locks:

- when you press **Lock** or **Ctrl+L**,
- after a few minutes without activity (5 by default – [Settings › Security](topic:settings#security)),
- when you minimize the window (can be turned off),
- always when Windows locks, you sign out or the computer goes to sleep.

When the vault locks, Phrasia also removes a password it copied to the clipboard (can be turned off).

## "Vault file changed" warning

Phrasia keeps a checksum of the vault file it last saved. If the file was changed outside Phrasia – for example an older copy was put back – you see a warning after unlocking. If you did not do it yourself, check that your items are complete and up to date.

## Forgot the password?

There is no way to recover it. **Forgot password? Erase vault…** on the locked screen securely erases the vault (you must type **ERASE**) so you can start again. Backups saved elsewhere are not touched – if you remember the password of an older backup, you can restore that instead ([Backups and recovery](topic:backups)).
"""),

        new("vault", "Working with items", "\uE8F1", """
# Working with items

The left side of the vault shows your items, the right side the selected item.

## Adding and editing

1. Click **New item** (or Ctrl+N). A new item gets a generated password straight away.
2. Fill in the title, **Username / e-mail**, password and **Website (URL)**. The ↻ button next to the password generates a new one with the current generator settings.
3. Mark **Critical account** for e-mail, banking, work or other important logins. Critical items are highlighted, shown first and need a stronger password.
4. Press **Save** (or Ctrl+S). A new item is saved and the next one is prepared right away.

**Delete** removes the selected item after confirmation.

## Copying

Use the copy buttons next to the username and password. The password is cleared from the clipboard automatically and never goes to the clipboard history or the cloud clipboard.

## Searching

Type into the search box to filter by title, username or website. In [Settings › General](topic:settings#general) you can include notes in the search.

## Badges in the list

- **CRITICAL** – a critical account,
- **REUSED** – the same password is used in more than one item,
- the strength bar – red for weak passwords, up to *Cosmic* for very strong ones,
- the line under the search box sums up how many items are reused or weak.

What counts as weak or old is set in [Settings › Password health](topic:settings#password-health).

## Changing the master password or PIM

**Change password / PIM…** changes the master password, the PIM, or both in one step. Leave a section empty to keep that value; each new value is entered twice. A higher PIM makes every guess (and every unlock) proportionally slower – the window shows how long offline guessing would take with the new combination.

> [!IMPORTANT]
> Header backups, vault backups and the exported device key keep the OLD password and PIM. After the change, make a new header backup and vault backup and export the device key again.
"""),

        new("health", "Password health & Analyze", "\uE9F9", """
# Password health & Analyze

**Analyze** checks every saved password on this computer – nothing is sent anywhere – and reports:

- **Reused** passwords – the same password in more than one item,
- **Weak** passwords – below the strength limit (60 bits, 75 bits for critical accounts, by default),
- **Old** passwords – not changed for over a year (by default),
- accounts that **look critical** (e-mail, bank…) but are not marked as such.

## Recommended steps

The report suggests what to do, with a button for each step:

- **Show items** – filters the list to the items that need attention. Fix one: open it, click ↻, **Save** – and change the password on the website too.
- **Mark critical** – marks the suggested accounts as critical.
- **Back up…** – saves a backup of the vault.

The limits for "weak" and "old" can be changed in [Settings › Password health](topic:settings#password-health).
"""),

        new("backups", "Backups and recovery", "\uE777", """
# Backups and recovery

## Automatic backups

By default Phrasia keeps the **10 newest** daily copies of the encrypted vault in a *Backups* folder next to the vault. You can change how many, how often (once a day or after every change) and the folder in [Settings › Backups](topic:settings#backups). A folder on another drive or in a cloud folder is a good idea – the copies stay encrypted.

## Manual backups (unlocked vault)

- **Back up vault…** – saves a copy of the whole encrypted vault (*.pgv).
- **Back up header…** – saves an encrypted copy of the vault header (salt and key settings, *.bak). If the header is ever damaged, it lets you repair the vault.

A backup opens with the master password and PIM that were valid **when it was made**. After changing your master password or PIM, make a new backup.

## Restoring (locked screen)

- **Restore vault from backup…** – replaces the vault with a backup. Enter the password the backup is protected with.
- **Check / restore header…** – like VeraCrypt: checks the vault header against a header backup without changing anything, or restores the header when the vault cannot be opened.

## Merging (unlocked vault)

**Import items from backup…** adds the items of a backup to your current vault without replacing it – useful when you made changes after the backup.

> [!NOTE]
> A backup is still bound to this PC like the vault itself. To open it elsewhere you need the device key – see [Moving to another PC](topic:moving). For a copy that opens anywhere, use the encrypted [.phrx export](topic:import-export#phrasia-export).
"""),

        new("moving", "Moving to another PC", "\uE8AB", """
# Moving to another PC

Because the vault is bound to this computer and Windows account, moving it takes two files: the **vault** (or a backup of it) and the **device key**.

## On the old PC

1. Unlock the vault and click **Export device key…**. The key is saved encrypted with your master password and PIM (*.pdk).
2. Make a copy of the vault with **Back up vault…** (or take the newest automatic backup).

Do the device-key export **right after creating the vault**, and again after every change of the master password or PIM (the file is protected by them). Keep it safe – without it, a Windows reinstall or a broken disk makes the vault impossible to open.

## On the new PC

1. Install Phrasia and open the **Vault** tab.
2. Enter your master password and PIM, then click **Import device key…** and choose the *.pdk file.
3. Click **Restore vault from backup…** and choose the vault copy, or put the vault file in place and click **Unlock**.

## Alternative: encrypted export

If you do not have the device key but can still unlock the vault on the old PC, use **Export items…** › *Encrypted Phrasia file (.phrx)*. It is protected by its own export password and opens on any computer. On the new PC create a new vault and import the file. See [Import and export](topic:import-export#phrasia-export).
"""),

        new("import-export", "Import and export", "\uE8B5", """
# Import and export

Both buttons are in the unlocked vault.

## Importing

**Import (.phrx, KeePass, CSV)…** recognizes the file by its content:

- **Phrasia export (.phrx)** – enter the export password. Items that already exist are skipped; newer versions of your items update them.
- **KeePass database (.kdbx)** – KeePass 2 and KeePassXC (KDBX 3.1 and 4.x). Enter the KeePass master password and/or choose the key file. The database is decrypted only in memory and is never changed.
- **KeePass XML export**.
- **CSV exports** of KeePassXC, Bitwarden, Proton Pass, 1Password, Chrome / Edge and Firefox – columns are recognized by their names.

Fields Phrasia has no place for – folder / group, tags, custom fields, 2FA (TOTP) secrets, attachment names – are kept at the end of the item's note. The KeePass recycle bin is skipped, and items you already have are not added twice, so importing the same file again adds nothing.

### KeePass

If the import fails:

- **Twofish encryption** is a KeePass plugin. In KeePass switch the encryption to AES-256 or ChaCha20 (*File › Database Settings › Security*), save, and import again.
- **KeePass 1.x (.kdb)** – open the file in KeePass 2 and save it as .kdbx.

A wrong KeePass password does not count toward the waits for wrong Phrasia passwords.

> [!WARNING]
> XML and CSV exports contain all passwords in plain text. Tick **Securely delete the export file after a successful import** – Phrasia overwrites the file before deleting it.

## Phrasia export

**Export items…** saves all items, only the items shown in the list (after a search or filter), or only the selected item. You always confirm with your master password.

### Encrypted Phrasia file (.phrx) – recommended

- protected by a separate **export password** (Argon2id + ChaCha20-Poly1305),
- **not bound to this PC** – it opens in Phrasia on any computer,
- for moving items, sharing selected logins, or an offline backup.

Choose a strong export password and do not send it the same way as the file. If you give the file to someone, do not use your master password.

### Unencrypted CSV – only for moving to another manager

For password managers that cannot read .phrx: **Generic** (title, username, password, url, notes), **Bitwarden**, or **Chrome / Edge / Firefox**.

> [!WARNING]
> Every password in a CSV is readable by anyone and any program that can open the file. Phrasia warns you about cloud-synced folders, and after the export it offers to overwrite and delete the file – import it into the other app first, then click **Yes**. If you keep it, Phrasia reminds you when it closes. Do not open the CSV in Excel.
"""),

        new("settings", "Settings", "\uE713", """
# Settings

Open **Settings** (top right) or press **Ctrl+,**. All settings are in this one window; press F1 inside it to jump here.

## Security

- **Lock automatically after** – minutes without a key press or click (5 by default).
- **Lock the vault when the window is minimized** – on by default.
- **Clear copied passwords after** – seconds until Phrasia clears a password it copied (20 by default). It only clears the clipboard if it still holds that password.
- **Clear a copied password when the vault locks** – on by default.

Locking Windows, signing out or sleep always lock the vault. The unlock strength (Tune, PIM, device binding, master password) re-encrypts the vault, so it is changed with the buttons in the unlocked vault.

## Privacy

- **Hide Phrasia from screenshots, screen recording and screen sharing** – on by default. Turn it off only when you need a screenshot.
- **Hide generated passwords after** – minutes of inactivity (3 by default).
- **Reveal masked generated passwords while the mouse is over them**.

## Password health

- **Weak below** – the strength limit for normal and for critical accounts (60 / 75 bits).
- **Flag passwords as old after** – 6 months to 3 years, or never.

Used by the list badges, the editor hint and [Analyze](topic:health).

## Backups

Automatic backups of the encrypted vault: how many copies to keep (or off), once a day or after every change, and the folder. See [Backups and recovery](topic:backups).

## General

- **Open Phrasia on** – the Generator or the Vault tab.
- **Search also looks inside notes**.
- **Theme** – follow Windows, light or dark.

## Updates & logs

- **Check GitHub for a newer version at startup**, **Check now**, offering a skipped version again, and the **Update channel** (Stable or Nightly). See [Updates](topic:updates).
- **Logging** – off, normal or detailed; how long to keep log files; **Delete all logs now**. The log never contains passwords, titles, usernames or notes.

## Advanced

**Remove Phrasia's safety limits** is for people who know what they are doing. Settings › Advanced › *Request removal of the limits…* opens a wizard:

1. **Read the risks** – *Next* unlocks after 30 seconds.
2. **Tick every statement** and **answer three check questions** correctly – a wrong answer locks the questions for 30 seconds and starts them over.
3. **Enter your master password and PIM** – if a vault exists, it must be unlocked; wrong attempts count toward the waits after wrong passwords.
4. **Type the random code** shown, for example `I ACCEPT THE RISK K7QM2X` (pasting is disabled), **choose for how long** – 15 minutes, 1 hour, 4 hours or 24 hours – and click **Save** in Settings.

After that a red banner in the main window counts down **5 minutes**. Until it reaches zero, **Cancel – keep the limits** stops everything. If you close Phrasia during the countdown, it starts again at the next start, so you always get the full time to change your mind.

### Always temporary

When the countdown ends, the limits are off **only for the time you chose**. The banner shows how long is left and the window title says *safety limits OFF until …*. When the time is up, the limits **come back on by themselves** – the auto-lock and clipboard return to safe values and the strict password rules apply again.

- **Turn the limits back on** in the banner (or in Settings) ends it early – no confirmation needed.
- **Extend…** keeps them off longer, but only deliberately: master password and PIM (an existing vault must be unlocked), a new code, and a new duration. The new time starts at that moment and is never added to the time left, so the limits are never off for more than 24 hours without you confirming it again.

With the limits off:

- the master password and the export password (.phrx) may have any length and strength – Phrasia still shows the strength and warns, but does not stop you,
- **Never** becomes available for the auto-lock and for clearing copied passwords.

### Extra work for weak passwords

A password below the requirements is accepted only if every guess costs an attacker more work. The cost of one guess is the vault's Argon2id work × PIM – about as long as unlocking takes on this PC:

| Password | Required work per guess |
|---|---|
| meets the requirements | no extra work (about 1 s by default) |
| below the requirements, 50 bits or more | at least 5 s |
| below 50 bits | at least 15 s |

- **New vault** – Phrasia measures this PC and tells you the smallest PIM that reaches the required work. Unlocking then takes about as long.
- **Change password / PIM…** – the Argon2id settings stay the same, so raise the PIM in the same window (Phrasia shows the smallest PIM that is enough), or first use **Tune to this PC…** with a longer unlock time.
- **Tune to this PC…** and lowering the PIM do not let a vault with a weak master password drop below the required work, even after the limits are turned back on.
- **Encrypted export (.phrx)** – a weak export password gets the strongest Argon2id settings this PC allows.

### How fast could someone guess it?

Under a new master password or export password Phrasia shows how long offline guessing would take on average – for this PC, for 100 PCs like it, and for a well-funded attacker (~100,000× this PC). The estimate uses the real cost per guess measured on this PC and the password's estimated strength. It only applies to someone who already has the vault file **and** this PC's device secret (for example malware on this PC) – without the device secret the vault cannot be attacked at all. The numbers are rough: treat a result in days or months as weak.

What never changes, because it protects the vault from other people: the waits after wrong passwords, the encryption and key-derivation strength, the PIM, the device binding, and locking when Windows locks, signs out or sleeps.

> [!CAUTION]
> A short or common master password can be guessed by anyone who gets the vault file and this computer – for example malware – no matter how good the encryption is. Turning the limits back on restores the safe auto-lock and clipboard defaults; a weak master password stays until you change it with **Change password / PIM…**.

When a choice weakens protection, the window says so in orange – the decision stays yours. **Reset all to defaults** restores the recommended values.
"""),

        new("security", "Security and privacy", "\uE8D7", """
# Security and privacy

## How your vault is protected

- **Key derivation:** your master password and PIM go through **Argon2id**, tuned so that each guess costs about a second and a lot of memory on this PC.
- **Encryption:** the vault is encrypted with authenticated encryption (**AES-256-GCM** / **ChaCha20-Poly1305**). Any change to the file is detected.
- **Device binding:** a secret stored with Windows DPAPI for your account is part of the key, so a copied vault file is useless on another computer.
- **Memory:** the key is kept protected in memory and secrets are wiped after use as far as .NET allows.
- **Attempts:** waits after wrong passwords slow down guessing at the keyboard.

## Privacy

- No account, no cloud, no telemetry. The only network request is the update check to GitHub, which sends just the app version – and it can be turned off.
- The settings file is encrypted for your Windows account.
- The local log is encrypted and never contains passwords, titles, usernames or notes.

## What Phrasia cannot protect against

> [!CAUTION]
> No program can protect you from malware on an already compromised computer – a keylogger can see what you type, and anything can read an unlocked vault. Unlock the vault only on a computer you trust, keep Windows updated, and lock the vault when you walk away.

- A weak or reused master password is the biggest risk – use **Suggest a strong password**.
- Unencrypted exports (CSV, XML) are readable by anyone – delete them right after use.

## Where your files are

| File | Location |
|---|---|
| Vault | `%APPDATA%\PassphraseGen\vault.pgv` |
| Settings and presets | `%APPDATA%\PassphraseGen\presets.dat` |
| Automatic backups (default) | `%APPDATA%\PassphraseGen\Backups` |
| Device secret | `%LOCALAPPDATA%\PassphraseGen` |
| Logs | `%LOCALAPPDATA%\PassphraseGen\logs` |
| App (Setup version) | `%LOCALAPPDATA%\Phrasia` |
"""),

        new("updates", "Updates", "\uE895", """
# Updates

Phrasia is distributed on GitHub in two forms – both update themselves in place and need no .NET installation:

- **Phrasia-win-Setup.exe** – installs for your user (no admin rights) into `%LOCALAPPDATA%\Phrasia`.
- **Phrasia-win-Portable.zip** – extract anywhere and run `Phrasia.exe`.

Both use the same vault and settings in your user profile.

## Updating

When a new version exists, a banner appears at the top of the window:

- **Update** downloads it, closes Phrasia safely (the vault is locked and secrets are cleared) and starts the new version.
- **Skip this version** – the version is not offered again (you can undo it in [Settings › Updates & logs](topic:settings#updates-logs)).
- **✕** hides the banner until the next start.

The check runs a few seconds after start if enabled in Settings; **Check now** checks immediately. Nothing is downloaded without your click.

## Update channel

In [Settings › Updates & logs](topic:settings#updates-logs) you choose where updates come from:

- **Stable** (default) – published releases.
- **Nightly** – an automatic build of the latest changes, made only on nights with new changes. It may contain bugs, so keep a backup of the vault.

Switching back from Nightly to Stable offers the newest stable version even when it is older than the nightly you have. If a nightly build changed the vault format, the older version may not open the vault – restore a backup made before trying nightly.

## Security of downloads

The program is not code-signed, so Windows SmartScreen may warn about it (*More info › Run anyway*). You can verify a download against the SHA-256 checksum published with the release:

`Get-FileHash .\Phrasia-win-Setup.exe -Algorithm SHA256`
"""),

        new("shortcuts", "Keyboard shortcuts", "\uE765", """
# Keyboard shortcuts

| Keys | Action |
|---|---|
| F1 | Help for the current screen |
| Ctrl+, | Settings |
| Enter | Generator: new password |
| Ctrl+C | Generator: copy the password |
| Ctrl+N | Vault: new item |
| Ctrl+S | Vault: save the item |
| Ctrl+L | Lock the vault |
| Enter | Lock screen: unlock |
| Esc | Close a dialog |

Double-click a generated variant to copy it.
"""),

        new("troubleshooting", "Troubleshooting & FAQ", "\uE9CE", """
# Troubleshooting & FAQ

### I forgot my master password or PIM.

The vault cannot be opened without them – there is no reset. If you remember the password of an older backup, use **Restore vault from backup…**. Otherwise **Forgot password? Erase vault…** lets you start over.

### The vault does not open after reinstalling Windows / on a new PC.

The vault is bound to the original Windows account. Import the device key you exported (**Import device key…** on the locked screen), then unlock. Without the device key the vault cannot be opened – see [Moving to another PC](topic:moving).

### "Next attempt possible in …"

You entered a wrong password several times. Wait until the countdown ends – it only runs while Phrasia is open. See [Unlocking and locking](topic:unlocking#wrong-attempts).

### The vault says the header is damaged.

Use **Check / restore header…** on the locked screen with your header backup (*.bak), or restore a whole backup. See [Backups and recovery](topic:backups).

### Screenshots or screen sharing show a black window.

That is the screen-capture protection. Turn it off for a moment in Settings › Privacy.

### My password is not copied / the clipboard is empty.

Phrasia clears copied passwords after the time set in Settings. Another program may also block the clipboard for a moment – try again.

### Windows SmartScreen warns about Phrasia.

The program is not code-signed. Click *More info › Run anyway*, and verify the download's SHA-256 checksum if you want to be sure ([Updates](topic:updates)).

### The KeePass import says the password is wrong.

Check whether the database also uses a key file. If it uses only a key file, leave the password empty. See [Import and export](topic:import-export#keepass).

### Where is my data?

See the table in [Security and privacy](topic:security#where-your-files-are).

### Something else is wrong.

Open **Logs** at the bottom of the window – the log shows what happened (never your passwords). You can report problems on GitHub: https://github.com/LUKICSLA/Phrasia/issues
"""),
    ];

    /// <summary>The topic with this id, or the first topic</summary>
    public static HelpTopic Get(string id) => Topics.FirstOrDefault(t => t.Id == id) ?? Topics[0];
}
