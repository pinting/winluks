# WinLUKS

> [!WARNING]
> **Disclaimer:** This project is a mad and dangerous experiment!
> I wanted a way to access a LUKS encrypted disk from Windows without
> booting up a Linux kernel. So I have been doing what the kiddos did
> with that recently released triple A game: asking Claude to do it!
> And not merely asking: I put an agent in a sandbox with a VM and run it
> in an infinite loop so it can write and test drivers on its own.
>
> Everything is provided as is with no warranty of any kind!
> It may corrupt your file system! Use at your own risk!
>
> **Under development!**

WinLUKS is the Windows counterpart of `cryptsetup`. It creates LUKS containers and opens them as ordinary
Windows volumes with any file system that Windows has a driver for.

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

The driver creates a volume device for each open container. Windows only loads it when a container is
opened. It isn't a filter driver and has no part in booting.

## Related projects

WinLUKS is developed as part of [volume-drivers](https://github.com/pinting/volume-drivers), which
holds the tests and the other drivers:

* [WinExt4](https://github.com/pinting/winext4) (`ext4`) reads and writes ext2, ext3 and ext4. A complete rewrite based on [Ext4Fsd](https://github.com/bobranten/Ext4Fsd).
* [WinBtrfsFork](https://github.com/pinting/winbtrfsfork) (`btrfs`) reads and writes Btrfs. A fork of Mark Harmstone's [WinBtrfs](https://github.com/maharmstone/btrfs).

## Features

* LUKS2 and LUKS1 with AES-128/192/256 in xts-plain64, xts-plain, cbc-essiv:sha256,
  cbc-plain64 or cbc-plain and sector sizes from 512 to 4096 bytes
* PBKDF2 (sha1, sha256, sha512), Argon2i and Argon2id
* Unicode passphrases, key files and header backups used as detached headers
* Partitions (GPT, MBR) and whole disks

WinLUKS refuses other ciphers, dm-integrity, containers being re-encrypted and unknown requirements.
Passphrases and key slots can only be changed with cryptsetup.

## Usage

From an elevated prompt:

```
winluks list [--json]                disks and partitions, marking LUKS containers
winluks dump <device>                header details
winluks open <device> [options]      unlock
    --letter X | --no-letter         drive letter (default: the first free one)
    --readonly                       read-only
    --allow-discards                 pass TRIM through (reveals which blocks are unused)
    --key-file F [--keyfile-offset N] [--keyfile-size N]
    --key-slot N                     try only this key slot
    --header F                       header backup to use instead of the one on the device
    --test-passphrase                check the passphrase, don't open
    --json                           machine-readable JSON output
winluks format <device> [options]    create a LUKS2 container, destroys what is on the device
    --fs ext4|btrfs|ntfs|exfat|fat32 open it and create this file system in it
    --label NAME                     name of the container and the file system
    --letter X                       drive letter for --fs
    --key-file F [--keyfile-offset N] [--keyfile-size N]
    --sector-size N                  encryption sector size, 512 to 4096 (default: fits the disk)
    --yes                            don't ask before overwriting the device
winluks close <X:|UUID|N|device> [--force]
winluks close --all [--force]
winluks status [--json]              open volumes, ciphers, I/O counters
winluks version [--json]
```

`<device>` can be `diskNpM` or `diskN` (as `winluks list` shows them), `\\.\PhysicalDriveN`,
`UUID=<luks uuid>`, `PARTUUID=<GPT partition GUID>` or an NT device path. Scripts should use `UUID=` (or
`PARTUUID=` with a detached header) because disk numbers can change.

`close` and Windows' "Safely remove" refuse while files on the volume are open. `close --force` closes
it anyway.

### Creating containers

```
C:\> winluks format disk1p1 --fs ext4 --label Backup
disk1p1, 931.5 GiB, holds data that Windows doesn't recognize.
EVERYTHING ON IT WILL BE LOST. Type yes in uppercase to go on: YES
New passphrase:
The same again:
```

This creates the container, opens it and formats the volume in it. Without `--fs` it only creates the
container.

* `winluks` starts the format program of the file system: `mkext4` from
  [WinExt4](https://github.com/pinting/winext4), `mkbtrfs` from
  [WinBtrfsFork](https://github.com/pinting/winbtrfsfork) or Windows' own `format`.
* The container is LUKS2 with AES-256 in xts-plain64 and Argon2id like cryptsetup's default. Unlocking
  takes about two seconds on the PC that created it and up to 1 GiB of memory.
* If the partition had a drive letter, the volume in the container gets it. Without `--fs` the letter is
  removed so that Windows doesn't offer to format the partition.
* It refuses the Windows volume, partitions that Windows needs to start, disks that still have
  partitions and volumes with open files.
* A partition of a Linux type that already has ext4 or Btrfs belongs to that driver. Delete it in Disk
  Management and create a new one without formatting it.
* On an SSD the whole partition is TRIMmed first. On a hard disk the old data stays readable until
  something is written over it.

Exit codes: 0 success, 1 usage, 2 wrong passphrase, 3 unsupported container, 4 busy, 5 other error.

## Limitations

* The volume key is in kernel memory while a container is open. A crash dump taken during that time
  can contain it. Closing a container wipes the key and every copy the driver can reach.
* `open` refuses to run while hibernation or Fast Startup is on. If you turn it on while a container is
  open, every volume is closed before Windows sleeps, hibernates or shuts down.
* `open` refuses containers on USB and other removable disks unless you allow them when installing. Always
  close the container before you unplug the disk. Pulling out a disk loses what isn't written yet.
* Disk Management shows a whole-disk container as an uninitialized disk. Initializing it overwrites
  the LUKS header.
* `--header` takes what `cryptsetup luksHeaderBackup` writes. Headers made with
  `cryptsetup luksFormat --header` are refused because the data of such a container starts at the
  beginning of the device.
* The volumes can't hold shadow copies, paging files, hibernation files or crash dumps.
* If a removable disk reports that its medium may have changed, the volume only stays open if its LUKS
  header is still there. With a detached header it is always closed. A USB stick that didn't answer
  for a while can cause this.
* Windows may not let go of an NTFS or exFAT volume if its disk is pulled out while in use. With NTFS
  this can also happen if many files were deleted right before the container is closed. The container is
  closed and its key is wiped but the driver can't be updated before the next restart.
* The volumes aren't plug and play devices. While one is open, each `diskpart` command takes 10 to 25
  seconds longer. PowerShell's storage commands such as `Get-Volume` and `Write-VolumeCache` don't find
  them. `Mount-DiskImage` and programs that flush files work.

## Performance

**NTFS vs. LUKS + ext4 vs. LUKS + btrfs on Samsung SSD 970 EVO Plus 1TB NVMe**

Measured with volume-drivers [`da69f2a`](https://github.com/pinting/volume-drivers/commit/da69f2a): WinLUKS
[`6a5f1a7`](https://github.com/pinting/winluks/commit/6a5f1a7), WinExt4
[`eecbfb0`](https://github.com/pinting/winext4/commit/eecbfb0) and WinBtrfsFork
[`7a1cae49`](https://github.com/pinting/winbtrfsfork/commit/7a1cae49).

![NTFS vs. LUKS + ext4 vs. LUKS + btrfs](screenshot.png)

## Building

```bash
sudo apt-get install -y gcc-mingw-w64-x86-64 cmake ninja-build osslsigncode openssl

make
```

## Installing

Copy the contents of `dist` into one folder on the Windows machine (for example `C:\winluks`).

1. Back up the disk you want to open. Open it with `--readonly` until you trust the driver.
2. If BitLocker protects the system drive, suspend it with `manage-bde -protectors -disable C:`.
   Otherwise it can ask for the recovery key after the next restart.
3. Turn off Secure Boot in the firmware settings. It doesn't allow test signing.
4. Turn off hibernation and Fast Startup with `powercfg /h off`.
5. If Microsoft Defender quarantines the files, exclude them (PowerShell):
   `Add-MpPreference -ExclusionPath C:\opt\volume-drivers,C:\Windows\System32\drivers\winluks.sys`
6. Run `install.bat`.

   ```
   install.bat [--allow-removable | --no-removable]
   ```

   Without a flag it asks whether to open containers on USB and other removable disks. Enter means no
   or keeps what is already set. To change this later, run it again with the flag. It also turns on test
   signing. If that wasn't on yet, restart Windows when it asks you to.

   The files go to `C:\opt\volume-drivers\winluks`. Its `bin` folder with `winluks.exe` and
   `winlukstray.exe` is added to the system `PATH`. Only administrators can change these folders because
   the tray icon runs from there as administrator. The installer stops if it finds a file in
   `C:\opt\volume-drivers` that an administrator didn't put there.
7. Click the lock icon in the system tray and pick a drive or use `winluks open` from an elevated prompt.
   Windows 11 hides new icons behind the arrow (^). Drag it to the taskbar to keep it visible.

For containers with ext4 or Btrfs, install [WinExt4](https://github.com/pinting/winext4) or
[WinBtrfsFork](https://github.com/pinting/winbtrfsfork) as well.

To uninstall, run `winluks close --all` and then `C:\opt\volume-drivers\winluks\uninstall.bat`. Once no
test-signed driver is installed, turn test signing off with `bcdedit /set testsigning off`.

## Licence

LGPL-2.1-or-later, see [LICENSE](LICENSE). It also lists the third-party code included.
