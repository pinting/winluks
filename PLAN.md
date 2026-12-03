# WinLUKS: a block-level LUKS1/LUKS2 decryption layer for Windows

## 1. Goal

Open Linux `cryptsetup` LUKS2 containers (and LUKS1) on Windows as ordinary block
devices, so that **any** Windows file system (NTFS, exFAT, FAT, ReFS, or a third-party
one) mounts on the decrypted view. This is the Windows equivalent of
`cryptsetup open` + `/dev/mapper/<name>`, and it doesn't depend on any particular file
system driver.

Non-goals for v1: creating LUKS containers (`luksFormat`), keyslot management,
online reencryption, `dm-integrity`, booting Windows from LUKS, TPM/FIDO tokens.

"Safe for daily use" means:
1. No data corruption. Every byte must round-trip with Linux dm-crypt, and this is
   proven against cryptsetup itself.
2. Flushes and write-through reach the disk. The tests check durability across power cuts.
3. A bug or a misused volume must never take down volumes that are not LUKS. The
   design has no filter driver and nothing in the boot path.
4. Clean behavior on removal, shutdown, low memory, Driver Verifier and forced close.
5. No plaintext or key exposure beyond what is unavoidable, and no new paths for
   non-admins.

## 2. Architecture

```
  NTFS / exFAT / ...  (mounted by the I/O manager on our volume's VPB)
          │  IRP_MJ_READ/WRITE/FLUSH/DEVICE_CONTROL (plaintext, payload-relative)
  ┌───────▼─────────────────────────────────────────┐
  │ \Device\WinLuksVolume<N>  FILE_DEVICE_DISK      │  winluks.sys (non-PnP,
  │  - AES-XTS / CBC-ESSIV / CBC-plain(64)          │   demand-start kernel service)
  │  - worker threads, preallocated bounce buffers  │
  │  - IOCTL whitelist (disk/mountdev/volume/storage)│
  └───────┬─────────────────────────────────────────┘
          │  ciphertext I/O at payload_offset + x, our own IRPs
  \Device\HarddiskVolume<M>  or  \Device\Harddisk<D>\Partition0 (whole disk)
          │   (the underlying device stays opened exclusively for the volume's lifetime)
        disk.sys / storport ...
```

**Why a virtual volume device rather than a filter driver.** This is the model
VeraCrypt has used for 20 years. A volume or disk *class upper filter* (the model of
BitLocker and DiskCryptor) sits in the I/O path of every volume, including C:. A bug
there makes Windows unbootable, and it must also hide the LUKS header by shifting
offsets and lengths across dozens of IOCTLs. Our device exists only while a container
is unlocked. When nothing is unlocked the driver isn't even loaded (demand start).

**Why not a virtual storport disk.** A LUKS payload almost always holds a file system
directly, with no partition table. A virtual *disk* would surface as an uninitialized
disk. A virtual *volume* matches how dm-crypt is used.

### 2.1 Components

| Component | Where | Role |
|---|---|---|
| `winluks.sys` | `src/driver/` | Control device `\Device\WinLuks` (admin + SYSTEM only). Creates, serves and tears down volume devices. Crypto data plane. Mount manager registration. Underlying-device PnP notifications. Shutdown flush. |
| crypto core | `src/common/luks_crypto.[ch]`, `sha256.c` | Constant-time AES with AES-NI. xts-plain64, xts-plain, cbc-essiv:sha256, cbc-plain64 and cbc-plain. 512–4096 B sectors. Shared by kernel and user mode. Verified against cryptsetup oracles by the host tests. |
| `libluks` | `src/lib/` | User mode. Parses LUKS1/LUKS2 headers (both LUKS2 headers, strict JSON). PBKDF2 and Argon2i/id (vendored PHC). AF merge. Digest verification. |
| `winluks.exe` | `src/cli/` | `list`, `dump`, `open`, `close`, `status`, `install`, `uninstall`. Device discovery, passphrase and key-file input, drive letters through the mount manager, Explorer notification. |

### 2.2 Control ABI (`src/include/winluks_ioctl.h`)

All requests are METHOD_BUFFERED on `\\.\WinLuks`. The device's DACL allows SYSTEM and
Administrators only. Structures have explicit padding and `C_ASSERT` sizes. Each
request carries an `abi_version` field.

* `IOCTL_WINLUKS_VERSION`: driver version, ABI version, AES-NI in use, crypto self-test result.
* `IOCTL_WINLUKS_OPEN`
  * In: underlying device NT path; LUKS version and UUID; cipher and mode; IV variant;
    encryption sector size; volume key (≤ 64 B); `payload_offset` and `payload_length`
    (bytes); `iv_tweak` (in 512 B units); flags `READONLY`, `ALLOW_DISCARDS`,
    `DETACHED_HEADER` and `NO_LOCK`.
  * Out: volume number and NT device name.
  * The driver re-validates everything. The payload must lie inside the device and be
    aligned to the logical sector size. The LUKS magic and UUID at offset 0 must match
    unless the header is detached. The same underlying device may not be open twice,
    nor the same UUID twice.
* `IOCTL_WINLUKS_CLOSE`: by volume number or UUID, with flag `FORCE`.
* `IOCTL_WINLUKS_LIST`: one entry per open volume: state, paths, UUID, geometry, flags and I/O counters.

The key is copied into non-paged pool and the IRP buffer is wiped before the request
completes. Keys are wiped at close.

### 2.3 Open sequence (kernel)

1. Validate the request structure, the privilege (SeManageVolumePrivilege is enabled by
   the CLI) and the ABI version.
2. `IoGetDeviceObjectPointer(path, FILE_READ_ATTRIBUTES)` gives a *direct device open*
   (no file system mount) for the data path.
3. Query the length (`IOCTL_DISK_GET_LENGTH_INFO`), the logical and physical sector
   sizes (`IOCTL_STORAGE_QUERY_PROPERTY` access alignment, falling back to geometry),
   writability, removability and TRIM support.
4. Exclusivity, unless `NO_LOCK`: `ZwCreateFile` the same path for read and write with
   no sharing (RAW mounts on it), retrying sharing violations for up to 5 s. The handle
   is held for the volume's lifetime. While it is held, nobody else can open the
   ciphertext volume, format it or run chkdsk on it. *(Implementation note: the first
   version used `FSCTL_LOCK_VOLUME` on that handle. Closing a locked RAW handle makes RAW
   report the unlock with a synchronous `IoReportTargetDeviceChange`, which deadlocked
   when the close ran inside PnP query-remove processing, i.e. on "Safely remove".)*
   The exclusive handle's file object must refer to the device of step 2: the name is
   resolved twice, and a name rebound in between (a disk removed and another one given
   its number) would otherwise lock one device and write to another
   (`STATUS_MEDIA_CHANGED`).
5. Identity, checked only now that nothing else can change the device: read the header
   location through the data path and check the LUKS magic, version and UUID. With a
   detached header the device has nothing to compare against, so instead it must not start
   with a partition table, a file system, BitLocker or another container's LUKS header
   (`common/luks_foreign.c`, shared with the CLI, which checks first and explains). Disk
   numbers change as disks come and go, so a stale `diskN` must never reach a write.
6. Run a known-answer test of the crypto context: encrypt then decrypt a test sector
   with the real key schedule, in both the software and the AES-NI paths.
7. Volume logical sector = max(encryption sector, underlying logical sector). The file
   system then never issues I/O smaller than one encryption sector, so no
   read-modify-write is needed. Reject an `offset` not aligned to it.
8. `IoCreateDevice(FILE_DEVICE_DISK [, FILE_READ_ONLY_DEVICE])` with an explicit DACL:
   SYSTEM and Administrators get full access, Everyone only gets read-attributes and
   synchronize. Like Windows' own volumes, no `FILE_DEVICE_SECURE_OPEN`: with it the
   I/O manager would apply this DACL to every file open through the file system too,
   and standard users couldn't write their files. The DACL governs direct opens of the
   volume; a named open that reaches the device instead of a file system is refused.
   Set `DO_DIRECT_IO` and `StackSize = lower + 1`. Create the worker pool and preallocate per-worker
   resources. Clear `DO_DEVICE_INITIALIZING`.
9. Register `EventCategoryTargetDeviceChange` on the lower file object.
10. `IOCTL_MOUNTMGR_VOLUME_ARRIVAL_NOTIFICATION`. The mount manager then queries our
    unique ID (`"WINLUKS:" + uuid`), device name and GPT attributes, and creates
    `\??\Volume{GUID}`. The CLI then assigns a drive letter through the mount manager
    (`IOCTL_MOUNTMGR_CREATE_POINT`) unless the mount manager restored a remembered one,
    and broadcasts `DBT_DEVICEARRIVAL` to Explorer.

### 2.4 Data path

* **Read.** The caller's IRP is forwarded to the lower stack (the offset is shifted by
  `payload_offset` and the lower file object is used). It reuses the caller's MDL, so
  no allocation happens. The completion routine queues the IRP to a worker. The worker
  decrypts in place, one 256 KiB window at a time through a preallocated partial MDL,
  and completes the IRP. Ciphertext is public, so landing it in the caller's buffer
  first is harmless.
* **Write.** A worker encrypts into its own preallocated 512 KiB non-paged bounce
  buffer. The caller's buffer is never modified: it may be a cache page or be submitted
  twice. The worker writes the bounce buffer with a reused, preallocated IRP and MDL,
  chunk by chunk, and propagates `SL_WRITE_THROUGH` / `SL_FT_SEQUENTIAL_WRITE`. The
  original IRP completes only after every chunk is on the lower device. **No memory
  allocation on the I/O path** gives forward progress for paging I/O under memory
  pressure.
* **Flush.** Forwarded to the lower device. Any write we completed before the flush
  was issued has already reached the lower device.
* **Bounds.** I/O must be inside the payload and aligned to the volume sector. Anything
  else fails with `STATUS_INVALID_PARAMETER`, as a disk would. A read-only volume fails
  writes with `STATUS_MEDIA_WRITE_PROTECTED`.
* **Lifetime.** Each IRP holds rundown protection. Teardown waits for the rundown
  before it frees keys, workers and buffers.
* **AES-NI.** On x64 only XMM registers are used, and they are saved around the calls
  (`KeSaveExtendedProcessorState`).

### 2.5 Volume IOCTLs: whitelist, everything else `STATUS_INVALID_DEVICE_REQUEST`

Mount manager: `QUERY_DEVICE_NAME`, `QUERY_UNIQUE_ID`, `QUERY_SUGGESTED_LINK_NAME`
(not supported), `LINK_CREATED/DELETED`, `QUERY_STABLE_GUID` (not supported).
Disk: `GET_DRIVE_GEOMETRY(_EX)`, `GET_LENGTH_INFO`, `GET_PARTITION_INFO(_EX)`
(synthesized: offset 0, IFS type), `SET_PARTITION_INFO` (no-op success), `VERIFY`
(bounds-checked), `IS_WRITABLE`, `CHECK_VERIFY`, `MEDIA_REMOVAL`, `UPDATE_PROPERTIES`.
Storage: `CHECK_VERIFY(2)`, `MEDIA_REMOVAL`, `GET_HOTPLUG_INFO` (DeviceHotplug=TRUE,
which keeps paging files off), `QUERY_PROPERTY` (device, access alignment, seek
penalty and TRIM; the rest is unsupported), and `MANAGE_DATA_SET_ATTRIBUTES` (TRIM:
translated and sector-shrunk if `ALLOW_DISCARDS`, otherwise a successful no-op).
Volume: `ONLINE`, `OFFLINE`, `IS_OFFLINE`, `IS_IO_CAPABLE`, `POST_ONLINE`,
`GET_GPT_ATTRIBUTES` (0), `IS_DYNAMIC` (false).
**Explicitly refused:** SCSI and ATA pass-through, `GET_VOLUME_DISK_EXTENTS` and
`STORAGE_GET_DEVICE_NUMBER`. These would let tools find the ciphertext disk and write
around the encryption. Layout IOCTLs and firmware IOCTLs are refused as well.
`IRP_MN_DEVICE_USAGE_NOTIFICATION` for paging, hibernation and dump files is refused.

### 2.6 Close, removal, shutdown, unload

* **Close.** The volume is marked *closing* and opens it never sees are refused.
  The driver opens the volume and sends `FSCTL_LOCK_VOLUME`. If files are open this
  fails with `STATUS_DEVICE_BUSY`, unless `FORCE` is set. Then `FSCTL_DISMOUNT_VOLUME`
  and `IOCTL_MOUNTMGR_DELETE_POINTS`. The mount manager must still be able to open the
  volume and query its name and unique ID at this point (otherwise the drive letter
  dangles and the mount manager's reference pins the driver image after unload).
  The *dead* state makes all further I/O fail.
  Then `IoDeleteDevice`, so new opens fail with no-such-device. The lock handle is
  closed, the rundown is waited for, the lower references are released, and the key
  and buffers are wiped and freed.
* **Underlying `QUERY_REMOVE`** (safe removal of a USB disk): attempt a non-forced
  close. If it succeeds the removal is allowed. Otherwise it is vetoed, and Windows
  reports "device in use".
* **Underlying `REMOVE_COMPLETE` without a prior query** (surprise removal): mark the
  volume dead immediately, then run a forced close from a work item. The volume behaves
  like a removed medium (`DO_VERIFY_VOLUME`, `STATUS_VERIFY_REQUIRED`), so the file
  system verifies, fails and lets go.
* **Target device relation.** `IRP_MN_QUERY_DEVICE_RELATIONS/TargetDeviceRelation` is
  answered with the underlying device's PDO, so handle-based device notifications and
  the file system's lock and dismount events reach applications: Explorer lets go of
  the drive when it's closed or the disk is removed. Refused during a PnP-driven
  teardown, where a synchronous notification could wait on the event being processed.
* **System shutdown.** A last-chance shutdown notification flushes every lower device.
  Volumes stay serviceable until then, because the file systems flush through us first.
* **Unload.** `DriverUnload` is set only while no volume exists, so `sc stop` can
  never yank a live volume.
* **Low memory.** Every allocation can fail without leaving a half-open volume: an open
  is all or nothing (if the PnP notification can't be registered or the mount manager
  won't take the arrival, the open is undone); the work item a surprise removal needs is
  allocated at open; the crypto self-test is retried at the next open if it couldn't get
  memory at load (a self-test that computes wrong results stays final).

### 2.6a Power transitions (`power.c`)

Nothing of an open volume may reach the hibernation file: not its key, and not a mounted
file system that Windows would resume while the disk may have been changed (dual boot).

* **Fast startup.** An open is refused (`STATUS_POWER_STATE_INVALID`) while
  `HiberbootEnabled` isn't 0 and hibernation is available
  (`SYSTEM_POWER_CAPABILITIES.SystemS4 && HiberFilePresent`). The CLI checks the same before
  asking for the passphrase and explains how to turn fast startup off.
* **Leaving S0.** A non-PnP driver gets no system power IRPs. It registers on
  `\Callback\PowerState` instead: `PO_CB_SYSTEM_STATE_LOCK` with FALSE arrives at
  PASSIVE_LEVEL before any device is told about the transition (and before the power
  manager takes the PnP lock), while the disks still run. It doesn't say whether the
  target is S3 or S4, and that doesn't matter: if a hibernation file can be written at all,
  every volume is closed with a forced close (flush, dismount, key wiped) in a work item
  the callback waits for (at most 120 s, so the transition can't hang on us). That covers
  hibernation, a hybrid shutdown, hybrid sleep (hibernation file written on the way into
  S3) and S3 turning into S4 later. Windows calls it before a shutdown (S5) too, so with
  hibernation on volumes are also closed cleanly then. With hibernation off, volumes stay
  open across sleep and until the last-chance shutdown flush.
  Opens are refused from the callback until the matching TRUE (back in S0); an open that
  races with it is either counted by the callback (which reads the list under the lock
  the open inserts under) or sees the flag.
* **Leftover key material.** Closing wipes the key schedules, but the compiler also leaves
  copies where no code names them: register spills, key-expansion temporaries, XMM
  registers that a context switch saves. AES-NI code clears XMM0-15 when done; the stack
  below the frames that ran crypto code is zeroed (`luks_burn_stack`): in every worker
  thread before it exits, at the end of the open IOCTL (key setup and the AES-NI check run
  on the caller's stack), and in the CLI after key derivation. The tests dump the guest's
  memory at the power-off after a hibernation and searches it for every 16-byte piece of
  the volume keys (a positive control first finds them while the volumes are open).

### 2.7 User mode (`winluks.exe`)

* `list`: enumerates `\\.\PhysicalDriveN` and their partitions (GPT and MBR) and
  whole disks with no partition table. Reads sector 0 and shows LUKS containers with
  their version, UUID and label, plus which ones are open.
* `dump <dev>`: header summary, like `cryptsetup luksDump`.
* `open <dev|UUID=…> [--letter X|--no-letter] [--readonly] [--allow-discards]
  [--key-file F [--keyfile-offset N] [--keyfile-size N]] [--key-slot N] [--header F]
  [--no-lock]`. The passphrase is read with echo off, or from stdin with `--key-file -`
  (cryptsetup semantics). Secrets live in VirtualLock'ed memory and are wiped. Argon2
  is multi-threaded.
* `close <X:|UUID|N> [--force]`, `status`, and `install` / `uninstall` (registers the
  demand-start service).
* Exit codes are stable for scripting: 0 OK, 1 usage, 2 wrong passphrase,
  3 unsupported, 4 busy, 5 other error.

## 3. LUKS coverage

| | Supported | Refused, with a clear message |
|---|---|---|
| LUKS1 | aes xts-plain64, xts-plain, cbc-essiv:sha256, cbc-plain64, cbc-plain; sha1/sha256/sha512 PBKDF2 | other ciphers (serpent, twofish, ...) |
| LUKS2 | the above; PBKDF2, argon2i, argon2id; sector 512–4096; both headers with seqid selection; keyslot priorities; persistent `allow-discards` flag; explicit and dynamic segment size | integrity (dm-integrity), multiple or reencrypt segments, `online-reencrypt` requirement, unknown requirements |
| Both | detached header file (`--header`), key files, partitions (GPT/MBR), whole disks | |

IV rule: the IV of an encryption sector at payload byte
`B` is `(B >> 9) + iv_tweak`, for every sector size.

## 4. Build

* MinGW-w64 cross-build with CMake and Ninja (`make`). The driver
  links `ntoskrnl`, `hal` and `gcc` with `-nostdlib --subsystem,native`. Binaries are
  test-signed with a generated dev certificate (`osslsigncode -ph`).
* The tests are a separate repository, volume-drivers: unit tests of the crypto core and
  libluks on the host, and an integration suite in a Windows VM.

## 5. Implementation phases

1. **Scaffold.** The crypto core and libluks, CMake, the host tests and the
   Makefile. The host tests must pass.
2. **Driver MVP.** Control device, open, close, the read/write/flush data path, the
   IOCTL whitelist and mount manager arrival. The CLI can open and close. Manual smoke
   test in the VM: NTFS on a cryptsetup-made container.
3. **Integration test harness** (volume-drivers). Disk images built rootless by cryptsetup, hot-plug or
   attach to the VM, deploy, run the steps, verify on the host.
4. **Robustness.** Removal notifications, forced close, shutdown, unload gating, the
   pagefile refusal, Driver Verifier, the low-resources simulation and the
   crash-consistency tests.
5. **Polish.** TRIM, read-only media, detached headers, key files, drive letters and
   Explorer notifications, docs, `make` targets.

## 6. Known limitations (documented for users)

* The volume key sits in non-paged RAM while a container is open. It can reach a crash
  dump written meanwhile to an unencrypted disk. (It can't reach the hibernation file:
  see 2.6a.)
* With hibernation enabled, volumes are closed before every sleep, and programs with
  files open on them lose those handles (data written is flushed first).
* For whole-disk containers with no partition table, Windows offers to "initialize"
  the disk. Doing that destroys the LUKS header.
* No Volume Shadow Copy, and no pagefile, hibernation or dump file on unlocked volumes.
