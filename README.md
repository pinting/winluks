# WinLUKS

> [!WARNING]
> **WORK IN PROGRESS**
>
> **Disclaimer:** This project is a mad and dangerous experiment!
> I have never ever developed a file system in my whole life, but I
> wanted a way to access a LUKS encrypted disk from Windows without
> booting up a Linux kernel. So I have been doing what the kiddos did
> with that recently released triple A game: asking Claude to do it!
> And not merely asking: I put an agent in a sandbox with a VM and run it
> in an infinite loop so it can write and test drivers on its own.
>
> Everything is provided as is, with no warranty!
> It may corrupt your file system! Use at your own risk!
> Not affiliated with or endorsed by any company mentioned here.

WinLUKS is the Windows counterpart of `cryptsetup open`. It opens Linux `cryptsetup` LUKS2
and LUKS1 containers as ordinary Windows volumes, so NTFS, exFAT, FAT, or any other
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
filter driver or part of the boot path, and Windows only loads it when a container is
opened. [GOAL.md](GOAL.md) describes the design, and the tests are in
[winvol](https://github.com/pinting/winvol).

## Supported

* LUKS2 and LUKS1 with AES-128/192/256 in xts-plain64, xts-plain, cbc-essiv:sha256,
  cbc-plain64, or cbc-plain, with sector sizes from 512 to 4096 bytes
* PBKDF2 (sha1, sha256, sha512), Argon2i, and Argon2id; key files; Unicode passphrases
* Partitions (GPT, MBR) and whole disks; detached headers

WinLUKS refuses other ciphers, dm-integrity, containers undergoing re-encryption, and
unknown requirements. It does not create containers or change key slots; use cryptsetup
for that.

## Usage

From an elevated prompt:

```
winluks install [winluks.sys]        install the driver (demand start)
winluks list                         disks and partitions, marking LUKS containers
winluks dump <device>                header details
winluks open <device> [options]      unlock
    --letter X | --no-letter         drive letter (default: the first free one)
    --readonly                       read-only
    --allow-discards                 pass TRIM through (reveals which blocks are unused)
    --key-file F [--keyfile-offset N] [--keyfile-size N]
    --key-slot N                     try only this key slot
    --header F                       detached LUKS header
    --test-passphrase                check the passphrase, don't open
winluks close <X:|UUID|N|device> [--force]
winluks close --all [--force]
winluks status                       open volumes, ciphers, I/O counters
winluks uninstall
```

`<device>` can be `diskNpM` or `diskN` (as `winluks list` shows them), `\\.\PhysicalDriveN`,
`UUID=<luks uuid>`, `PARTUUID=<GPT partition GUID>`, or an NT device path. Because disk
numbers change as disks come and go, scripts should use `UUID=` (or `PARTUUID=` with a
detached header).

`close` refuses to run while files or the raw volume are open, and "Safely remove" on the
disk does the same. Pass `close --force` to close it anyway.

Exit codes: 0 success, 1 usage, 2 wrong passphrase, 3 unsupported container, 4 busy,
5 other error.

## Limitations

* The volume key stays in kernel memory while a container is open, so a crash dump taken
  during that time can contain it.
* When hibernation is enabled, `open` refuses to run while fast startup is on, and every
  volume is closed before Windows sleeps, hibernates, or shuts down.
* WinLUKS volumes do not support shadow copies or paging, hibernation, and crash dump
  files.
* Disk Management shows a whole-disk container as an uninitialized disk; initializing it
  overwrites the LUKS header.
* The driver is test-signed, so Windows must run with `bcdedit /set testsigning on`.

## Building

```bash
sudo apt-get install -y gcc-mingw-w64-x86-64 cmake ninja-build osslsigncode openssl
make        # dist/winluks.sys and dist/winluks.exe (BUILD_TYPE=Debug: a debug build)
```

## Licence

LGPL-2.1-or-later. [LICENSE](LICENSE) also lists the third-party code included.
