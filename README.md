# WinLUKS

> [!WARNING]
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

LUKS1/LUKS2 block-level decryption for Windows: unlocked containers appear as ordinary
volumes, so any Windows file system mounts on them. Work in progress; the design is in
[PLAN.md](PLAN.md).

## Licence

LGPL-2.1-or-later. [LICENSE](LICENSE) holds the licence text and the acknowledgements.
