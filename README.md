# Secure Wipe

Right-click any file or folder in Windows Explorer → **Secure Wipe**. The file is overwritten and permanently destroyed, using the most reliable method for the kind of drive it lives on.

![platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011-blue) ![network](https://img.shields.io/badge/network-none-brightgreen) ![size](https://img.shields.io/badge/source-1%20file-lightgrey)

## Why I made my own

Pressing Delete doesn't actually remove anything. It only marks the space as free, and recovery tools can get the file back. I wanted a fix that I could fully trust, and I couldn't find one that fit all of this:

- **Small enough to read.** The whole app is one C# file. You can read every line that touches your data in one sitting.
- **No internet, no telemetry, no updater, no account.** A tool that destroys data has no reason to go online, so this one has no code that can.
- **No bundled installer.** You build it yourself from the source with the compiler that already ships with Windows. Nothing is downloaded and you don't need admin rights.
- **Right there in Explorer.** No separate app to open or command line to remember: right-click and it's done.
- **Picks the method for the drive.** Overwriting works differently on a hard drive than on an SSD or a USB stick, so the tool checks which one it's dealing with and adapts.

## Security: small, offline, and locked down

This is a tiny program with no internet connection, built to be as secure as a file-level wipe tool can be.

- **No network code at all.** It doesn't use `System.Net`, sockets, HTTP or DNS. You can check this yourself: `findstr /i "System.Net Http Socket Dns" src\Program.cs` finds nothing.
- **The only way it talks to anything is local and private.** When you select several files, Explorer starts one copy of the app per file, and those copies pass the file paths to the first copy through a Windows named pipe. That pipe:
  - only accepts connections from **your own user account**
  - **explicitly refuses network connections**, so another machine can't reach it over SMB
- **It never starts other programs** and has no plugins, scripts or auto-update.
- **It asks before destroying anything.** The confirmation lists every item, the total size, the method and any warnings, and **No** is the default button.
- **It refuses to wipe dangerous targets:** drive roots, `Windows`, `Program Files`, `ProgramData`, `C:\Users`, your profile, Desktop and Documents folders themselves, and its own folder.
- **It never follows links.** If a folder contains a junction or symlink, only the link is removed and whatever it points to is left alone. This is tested.
- **Its log doesn't reveal what you deleted.** It records counts only, such as `files=3 errors=0`, never file names.
- **It's installed for your user only** under `%LOCALAPPDATA%`, with menu entries in `HKCU`. No admin rights, no services, nothing running in the background.

## How it wipes

| Drive | What happens |
|---|---|
| **Hard drive** | Overwrites the file in place with cryptographically random data, including the slack space at the end of its last cluster, and forces the writes past the disk cache. Then it renames the file several times to random names, resets its timestamps and deletes it. |
| **SSD (TRIM on)** | Overwrites with random data, then shrinks the file to zero bytes. Freeing those blocks makes Windows send **TRIM**, so the SSD erases them itself. Then it scrubs the name and deletes the file. |
| **SSD (TRIM off), USB stick, SD card** | Overwrites with random data, scrubs the name, deletes, and warns you about the limits below. |
| **Network share** | Overwrites with random data, deletes, and warns that the server may keep its own copies. |

On every drive type, hidden *alternate data streams* (such as the `Zone.Identifier` tag on downloaded files) are wiped too, and read-only files are handled.

It uses a single random pass, following NIST SP 800-88. On modern drives, extra passes like the "7-pass DoD" method add time, not security.

### Honest limits

No tool that works on individual files can *guarantee* erasure on every kind of storage, and you should be suspicious of any tool that claims it can.

- **SSDs and flash drives** move data around internally (wear levelling), so old copies can sit in blocks the OS can't reach. TRIM gets very close. For certainty, turn on **BitLocker**: then any leftover copies are only encrypted data.
- **OneDrive or Dropbox** keep their cloud copies. The app warns you when an item is inside OneDrive.
- **System Restore, shadow copies and backups** may hold older versions.
- **NTFS-compressed files and ReFS volumes** may write new data to new locations. The app warns you about these.

## Install (easy way)

1. Download **`SecureWipe.exe`** from the [latest release](../../releases/latest).
2. Double-click it and choose **Yes**.
3. Done. Right-click any file or folder and choose **Secure Wipe**. On Windows 11, it's under **Show more options**.

To **uninstall**, double-click `SecureWipe.exe` again and choose **No (uninstall)**.

> **"Windows protected your PC"?** The exe isn't code-signed (signing certificates cost money), so SmartScreen warns about it. Click **More info → Run anyway**. If you'd rather not trust a downloaded exe, use the build-it-yourself option below. The release notes include the file's SHA-256 so you can check it with `Get-FileHash SecureWipe.exe`.

It installs for your user only, into `%LOCALAPPDATA%\Programs\SecureWipe`. It needs no admin rights and doesn't download anything.

## Install (build it yourself)

If you don't want to trust a prebuilt exe, build it from the source in this repo. Open PowerShell in this folder:

```powershell
.\build.ps1      # compiles bin\SecureWipe.exe with Windows' built-in C# compiler
.\install.ps1    # installs it and adds the right-click entry
.\uninstall.ps1  # removes it again
```

## Command line

```
SecureWipe.exe                 double-click: install / uninstall
SecureWipe.exe [--yes] [--silent] <path> [<path> ...]
  --yes        skip the confirmation dialog
  --silent     no windows at all; exit code 0 = success
  --install    add the right-click entry (with --silent: no dialogs)
  --uninstall  remove it
  --selftest <folder>  checks that the overwrite really replaces the bytes
```
