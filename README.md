# WinLUKS

> [!WARNING]
> **Disclaimer:** This project is a mad and dangerous experiment!
> I wanted a way to access a LUKS encrypted disk from Windows without
> booting up a Linux kernel. So I have been doing what the kiddos did
> with that recently released triple A game: asking Claude to do it!
> And not merely asking: I put an agent in a sandbox with a VM and run it
> in an infinite loop so it can write and test drivers on its own.
>
> Everything is provided as is, with no warranty of any kind!
> It may corrupt your file system! Use at your own risk!

WinLUKS is the Windows counterpart of `cryptsetup open`. It opens Linux `cryptsetup` LUKS2
and LUKS1 containers as ordinary Windows volumes, so NTFS, exFAT, FAT or any other
Windows file system can mount on the decrypted data. Because it uses dm-crypt's on-disk
format, a container opens on either system.

```
C:\> winluks list
DEVICE           SIZE  TYPE   UUID                                 STATUS
disk0p3      62.9 GiB  -
disk1p1     931.5 GiB  LUKS2  3f1c0d6e-0f5a-4f3e-9a51-6d1c2b7e8a90 label "backup"

C:\> winluks open disk1p1
Enter passphrase for disk1p1:
opened disk1p1 as E: (volume 1, NTFS)

C:\> winluks close E:
closed volume 1
```

The driver (`winluks.sys`) creates a volume device for each unlocked container. It isn't a
filter driver or part of the boot path and Windows only loads it when a container is
opened.

**NTFS vs. LUKS + ext4 Samsung SSD 870 EVO 1TB SATA3**

![Samsung SSD 870 EVO 1TB WinLUKS and WinExt4](screenshot.png)

## Tests and related drivers

WinLUKS is developed and tested as part of [volume-drivers](https://github.com/pinting/volume-drivers): the tests are in
that repository, not in this one. It also holds the other drivers:

* [WinExt4](https://github.com/pinting/winext4) (`ext4`) reads and writes ext2, ext3 and ext4. A complete rewrite, based on Ext4Fsd.
* [WinBtrfs](https://github.com/pinting/winbtrfs) (`btrfs`) reads and writes Btrfs. Mark Harmstone's WinBtrfs, with several parts reworked or rewritten.

## Supported

* LUKS2 and LUKS1 with AES-128/192/256 in xts-plain64, xts-plain, cbc-essiv:sha256,
  cbc-plain64 or cbc-plain, with sector sizes from 512 to 4096 bytes
* PBKDF2 (sha1, sha256, sha512), Argon2i and Argon2id; key files; Unicode passphrases
* Partitions (GPT, MBR) and whole disks; detached headers

WinLUKS refuses other ciphers, dm-integrity, containers undergoing re-encryption and
unknown requirements. It does not create containers or change key slots; use cryptsetup
for that.

## Usage

From an elevated prompt:

```
winluks install [winluks.sys]        install the driver (demand start)
    --allow-removable                allow containers on USB and removable disks
winluks list [--json]                disks and partitions, marking LUKS containers
winluks dump <device>                header details
winluks open <device> [options]      unlock
    --letter X | --no-letter         drive letter (default: the first free one)
    --readonly                       read-only
    --allow-discards                 pass TRIM through (reveals which blocks are unused)
    --key-file F [--keyfile-offset N] [--keyfile-size N]
    --key-slot N                     try only this key slot
    --header F                       detached LUKS header
    --test-passphrase                check the passphrase, don't open
    --json                           machine-readable JSON output
winluks close <X:|UUID|N|device> [--force]
winluks close --all [--force]
winluks status [--json]              open volumes, ciphers, I/O counters
winluks version [--json]
winluks uninstall
```

`<device>` can be `diskNpM` or `diskN` (as `winluks list` shows them), `\\.\PhysicalDriveN`,
`UUID=<luks uuid>`, `PARTUUID=<GPT partition GUID>` or an NT device path. Because disk
numbers change as disks come and go, scripts should use `UUID=` (or `PARTUUID=` with a
detached header).

`close` refuses to run while files or the raw volume are open and "Safely remove" on the
disk does the same. Pass `close --force` to close it anyway.

Exit codes: 0 success, 1 usage, 2 wrong passphrase, 3 unsupported container, 4 busy,
5 other error.

## Limitations

* The volume key stays in kernel memory while a container is open, so a crash dump taken
  during that time can contain it.
* `open` refuses containers on USB and other removable disks unless WinLUKS was installed
  with them allowed (`install.bat` asks): pulling a disk out while a file system on it is
  mounted loses what hasn't been written yet. `install.bat` keeps what is set unless told
  otherwise; `winluks install` refuses them again without `--allow-removable`. If you allow
  them, always close the container before you unplug the disk.
* `open` refuses to run while hibernation is on, and with it fast startup, which needs
  hibernation; nothing overrides this. Turn both off with `powercfg /h off`. If hibernation is
  turned on while a container is open, every volume is closed before Windows sleeps,
  hibernates or shuts down. Closing wipes the key
  and every copy the driver can reach: the cipher runs at `DISPATCH_LEVEL` in short chunks
  so Windows never saves its XMM registers (which hold round keys) anywhere but the current
  stack, and that stack is zeroed afterwards (the YMM registers of the VAES cipher are
  cleared after every chunk). Test F12 searches the guest's RAM for the
  key after hibernation and after a hybrid shutdown.
* WinLUKS volumes do not support shadow copies or paging, hibernation and crash dump
  files.
* `winluks.sys` can't be replaced while containers are open: `winluks install` (and
  `install.bat`) stops the old driver when it can, and otherwise puts the new one in place
  for the next restart and says so.
* If a removable disk reports that its medium may have been changed (a USB stick that didn't
  answer for a while does so too), the volume stays open if the LUKS header it was opened with
  is still there. Otherwise, and always with a detached header, it is closed at once, as if
  the disk had been pulled out.
* If a disk with NTFS or exFAT is pulled out while files are being written to it, Windows
  doesn't always let go of the old volume. It is closed and its key wiped, and containers can
  be opened as before, but the driver can't be stopped and started again (to update it, say)
  before the next restart. With ext4 this hasn't been seen.
* Disk Management shows a whole-disk container as an uninitialized disk; initializing it
  overwrites the LUKS header.
* The driver is test-signed, so Windows must run with test signing on; `install.bat` turns it on.

## Building

```bash
sudo apt-get install -y gcc-mingw-w64-x86-64 cmake ninja-build osslsigncode openssl
make
```

## Installing

Copy the contents of `dist` (`winluks.sys`, `winluks.exe`, `winlukstray.exe`, `install.bat`,
`uninstall.bat`) into one folder on the Windows machine (for example `C:\winluks`).

1. Back up the disk you want to open. Open it with `--readonly` until you trust the driver.
2. If BitLocker protects the system drive, suspend it first (`manage-bde -protectors -disable C:`),
   otherwise changing the boot configuration can trigger BitLocker recovery.
3. Turn off Secure Boot in the UEFI firmware settings. Windows doesn't allow test signing
   while Secure Boot is on.
4. Turn off hibernation and Fast Startup (`powercfg /h off` turns off both); `open` refuses
   to run while hibernation is on.
5. Optionally exclude the install folder from Microsoft Defender so it doesn't quarantine the
   freshly built binaries: `Add-MpPreference -ExclusionPath C:\opt\bin` (PowerShell).
6. Run `install.bat` (double-click or run from a prompt — if not already elevated, it
   automatically requests Administrator privileges via UAC):

   ```
   install.bat [--allow-removable | --no-removable]
   ```

   It asks whether to open containers on USB and other removable disks, too (see Limitations),
   unless one of the flags says so. Enter means no, or over an existing installation what is set.

   It turns on test signing (`bcdedit /set testsigning on`) and, if it wasn't on yet, asks for
   a restart.

   It copies `winluks.sys`, `winluks.exe`, `winlukstray.exe`, and `uninstall-winluks.bat`
   to `C:\opt\bin`, installs and starts the demand-start kernel driver,
   adds `C:\opt\bin` to the system `PATH` if not already present, registers `winlukstray.exe`
   as a logon auto-start task (`WinLuksTray`) if not already present, and starts the tray icon.
   Only administrators may change `C:\opt\bin` (the tray runs from it as administrator), nor
   rename `C:\opt`: the installer sets that, and stops if it finds a file there that an
   administrator didn't put there.

7. Open a container from the system tray (`winlukstray.exe` — click the lock icon and pick a
   drive to enter its passphrase) or from an elevated prompt:

   ```
   winluks list
   winluks open disk1p1 --readonly
   ```

To open ext4 file systems inside containers, also install
[WinExt4](https://github.com/pinting/winext4): it mounts the ext4 volume WinLUKS creates
and gives it a drive letter.

To uninstall, close every volume (`winluks close --all`) and run
`C:\opt\bin\uninstall-winluks.bat` (or `uninstall.bat` from `dist` — it also auto-elevates
via UAC). Turn test signing off again with `bcdedit /set testsigning off` once no test-signed
driver is installed.

## Licence

LGPL-2.1-or-later. [LICENSE](LICENSE) also lists the third-party code included.
