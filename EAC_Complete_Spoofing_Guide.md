# EAC Complete HWID Spoofing & Anti-Detection Guide

> Comprehensive research document covering everything that needs to be spoofed to avoid Easy Anti-Cheat HWID bans, and how to avoid the spoofer itself being detected.  
> Based on: EAC kernel driver reverse engineering, Spofniger audit report, community research, and public anti-cheat analysis.

---

## Table of Contents

1. [How EAC Collects Hardware IDs](#1-how-eac-collects-hardware-ids)
2. [Complete HWID Spoofing Checklist](#2-complete-hwid-spoofing-checklist)
3. [Usermode vs Kernel: Why Registry-Only Spoofing Fails](#3-usermode-vs-kernel-why-registry-only-spoofing-fails)
4. [EAC Spoofer Detection Methods](#4-eac-spoofer-detection-methods)
5. [Kernel Driver Forensics & Artifact Cleanup](#5-kernel-driver-forensics--artifact-cleanup)
6. [Game-Specific Traces (Rust / Fortnite / Apex)](#6-game-specific-traces-rust--fortnite--apex)
7. [Anti-Detection Best Practices](#7-anti-detection-best-practices)
8. [Spofniger Current Status & Gaps](#8-spofniger-current-status--gaps)
9. [Priority Implementation Roadmap](#9-priority-implementation-roadmap)

---

## 1. How EAC Collects Hardware IDs

EAC uses **6+ independent HWID collection paths**, most operating at kernel level via IOCTLs that bypass any registry or WMI-level spoofing.

### 1.1 Disk Drive Serial Numbers (CRITICAL)

EAC's kernel driver queries disk serials through **three separate IOCTL paths**:

| Method | IOCTL Code | What It Reads | Bypassable via Registry? |
|--------|-----------|---------------|-------------------------|
| **ATA IDENTIFY** | `IOCTL_ATA_PASS_THROUGH` (0x4D02C) | ATA IDENTIFY DEVICE command → serial at word offset 10-19 | **NO** |
| **Storage Query** | `IOCTL_STORAGE_QUERY_PROPERTY` (0x2D1400) | `StorageDeviceProperty` → `SerialNumberOffset` from `STORAGE_DEVICE_DESCRIPTOR` | **NO** |
| **SMART** | `SMART_RCV_DRIVE_DATA` (0x7C088) | SMART data → serial from identify buffer | **NO** |

**How EAC does it (kernel flow):**
1. Opens `\\.\PhysicalDrive0`, `\\.\PhysicalDrive1`, etc. via `ZwCreateFile`
2. Sends `IRP_MJ_DEVICE_CONTROL` directly to the disk device object's driver stack
3. Reads serial number from the raw device response buffer
4. Hashes the serial and sends it to EAC servers

**Why registry fails:** Changing `HKLM\SYSTEM\CurrentControlSet\Enum\SCSI\...\DeviceDesc` or related registry keys does NOT affect what the physical disk controller returns to an IOCTL. EAC reads from the **hardware** directly, not the registry.

**Correct spoof approach:**
- Hook the disk miniport driver's `IRP_MJ_DEVICE_CONTROL` dispatch routine in kernel mode
- Intercept `IOCTL_ATA_PASS_THROUGH`, `IOCTL_STORAGE_QUERY_PROPERTY`, and `SMART_RCV_DRIVE_DATA`
- Replace the serial number bytes in the output buffer before the IRP completes
- Must handle **all three IOCTLs** — EAC uses them redundantly for cross-checking

### 1.2 SMBIOS / DMI Data (CRITICAL)

EAC reads SMBIOS directly from **physical memory** using `MmMapIoSpace`, bypassing the registry entirely.

| Data Type | SMBIOS Table Type | Fields Read |
|-----------|------------------|-------------|
| **BIOS Info** | Type 0 | Vendor, Version, Release Date |
| **System Info** | Type 1 | Manufacturer, Product Name, **Serial Number**, **UUID** |
| **Baseboard** | Type 2 | Manufacturer, Product, **Serial Number** |
| **Chassis** | Type 3 | Manufacturer, **Serial Number**, **Asset Tag** |

**How EAC does it:**
1. Reads `\Registry\Machine\HARDWARE\DESCRIPTION\System` for SMBIOS table physical address
2. Calls `MmMapIoSpace` to map the physical SMBIOS table into kernel virtual memory
3. Parses the raw SMBIOS structures (entry point → structure table → string tables)
4. Extracts serial numbers, UUID, and other identifiers directly from the binary data

**Why registry fails:** `HKLM\HARDWARE\DESCRIPTION\System\BIOS\SystemSerialNumber` is only a **cached copy**. EAC reads the actual firmware table from physical memory. Registry changes don't touch the firmware.

**Correct spoof approach:**
- Hook `MmMapIoSpace` and detect when EAC maps the SMBIOS physical region
- Return modified SMBIOS data with spoofed serials/UUID
- OR: Hook `GetSystemFirmwareTable` / `NtQuerySystemInformation(SystemFirmwareTableInformation)` at kernel level
- OR: Use a hypervisor to intercept physical memory reads to the SMBIOS region

### 1.3 Network Interface (MAC Address) (CRITICAL)

EAC queries the **permanent/factory MAC address** using `OID_802_3_PERMANENT_ADDRESS`, which cannot be overridden by registry `NetworkAddress` settings.

| Method | OID | What It Returns |
|--------|-----|-----------------|
| **Permanent MAC** | `OID_802_3_PERMANENT_ADDRESS` | Factory-burned MAC address |
| **Current MAC** | `OID_802_3_CURRENT_ADDRESS` | Currently active MAC (can be overridden) |

**How EAC does it:**
1. Enumerates network adapters via `NdisMGetDeviceProperty` or `IoGetDeviceInterfaces`
2. Sends `IOCTL_NDIS_QUERY_GLOBAL_STATS` with OID `0x01010102` (OID_802_3_PERMANENT_ADDRESS)
3. The NDIS stack returns the MAC burned into the NIC firmware
4. `NetworkAddress` registry override only affects `OID_802_3_CURRENT_ADDRESS`, not the permanent one

**Why registry fails:** Setting `NetworkAddress` in the NIC's registry key only changes the current/operational MAC. EAC specifically queries the **permanent** address which comes from the NIC's EEPROM/firmware.

**Correct spoof approach:**
- Hook the NDIS miniport driver and intercept `OID_802_3_PERMANENT_ADDRESS` queries
- Replace the returned bytes with spoofed MAC
- Must also spoof `OID_802_3_CURRENT_ADDRESS` for consistency

### 1.4 Monitor EDID (HIGH)

EAC collects **monitor Extended Display Identification Data (EDID)** which contains a unique serial per monitor.

| Registry Path | What's Read |
|---------------|-------------|
| `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\<MonitorID>\...\Device Parameters\EDID` | 128-byte EDID block with manufacturer ID, serial # at bytes 12-15, descriptor serial string |

**How EAC reads it:**
1. Enumerates `DISPLAY` device class in registry
2. Reads the `EDID` binary blob from `Device Parameters`
3. Can also use `SetupDiGetDeviceRegistryProperty` or WMI `WmiMonitorID` class
4. Extracts monitor serial number and model from EDID descriptors

**Why this matters:** Monitor EDID is commonly overlooked by spoofers. It's a persistent hardware identifier that survives OS reinstallation. Many users who spoof everything else still get rebanned because of monitor EDID.

**Correct spoof approach:**
- Modify the `EDID` binary registry value under each monitor's Device Parameters
- Hook `SetupDiGetDeviceRegistryProperty` for `DISPLAY` class devices
- For kernel-level: hook the monitor I2C/DDC communication
- The EDID is a fixed 128-byte structure — the serial is at offset 12-15 (binary) and in descriptor blocks (ASCII)

### 1.5 TPM (Trusted Platform Module) (HIGH)

EAC reads the TPM **Endorsement Key (EK) certificate** which is a factory-unique cryptographic identifier.

| Method | What It Reads |
|--------|---------------|
| `Tbsi_GetDeviceInfo` | TPM version, manufacturer |
| `NCryptOpenStorageProvider` → `NCryptGetProperty` | EK Certificate — globally unique per TPM chip |
| Registry: `HKLM\SYSTEM\CurrentControlSet\Services\TPM\WMI` | TPM status and properties |

**How EAC does it:**
1. Opens the TPM Base Services (TBS) interface
2. Queries TPM for its Endorsement Key certificate
3. The EK cert is a hardware-rooted unique identifier burned into the TPM chip
4. Cannot be changed by software — it's in tamper-resistant hardware

**Why this is dangerous:** The EK cert is one of the few identifiers that **cannot be spoofed at all** without physically replacing the TPM chip or disabling it in BIOS.

**Mitigation:**
- Disable TPM in BIOS before playing (if the game/anti-cheat doesn't require it)
- Hook `Tbsi_*` and `NCrypt*` API calls at kernel level and return "no TPM present"
- Hook `NtDeviceIoControlFile` for the TPM device (`\\.\TPM`) and fail the IOCTLs
- Windows 11 requires TPM 2.0 — disabling may not be an option

### 1.6 GPU Identifiers (MEDIUM)

| Method | What It Reads |
|--------|---------------|
| WMI `Win32_VideoController` | GPU name, PNP device ID, driver version |
| Registry: `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}` | GPU device properties |
| DirectX `IDXGIAdapter::GetDesc` | Vendor ID, Device ID, SubSys ID, Revision, LUID |
| `ContainerID` under device instance | Unique container GUID |

**Correct spoof approach:**
- Spoof `ContainerID` in registry for the GPU device instance
- Hook `IDXGIAdapter::GetDesc` to return modified LUID/SubSysID
- Modify WMI responses for `Win32_VideoController`

### 1.7 Volume & Partition Identifiers (MEDIUM)

| Method | What It Reads |
|--------|---------------|
| `GetVolumeNameForVolumeMountPoint` | Volume GUID path (`\\?\Volume{GUID}\`) |
| `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` | Physical disk layout |
| `NtQueryVolumeInformationFile` / `FileFsVolumeInformation` | Volume serial number |
| Registry: `HKLM\SYSTEM\MountedDevices` | Mounted device identifiers |

**Notes:**
- Volume serial numbers are generated during format and stored in the filesystem header (VBR)
- Can be changed with tools like `VolumeID` from Sysinternals
- EAC may query volume serials via kernel IOCTL or `NtQueryVolumeInformationFile`

### 1.8 CPU Identifier (LOW-MEDIUM)

| Method | What It Reads |
|--------|---------------|
| `CPUID` instruction | Processor brand string, family/model/stepping, feature flags |
| `__rdtsc` | TSC for timing (not an ID, but used for measurements) |
| Registry: `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` | Processor name, identifier, MHz |

**Notes:**
- CPU IDs are **not unique per chip** (same model = same ID), but they contribute to the overall hardware fingerprint
- EAC uses CPUID as part of a composite hash — if everything else changes but the CPU stays the same, it's a weaker signal
- Generally does NOT need spoofing unless you're trying to look like a completely different machine

### 1.9 Windows Installation Identifiers (MEDIUM)

| Registry Path | Value | Purpose |
|---------------|-------|---------|
| `HKLM\SOFTWARE\Microsoft\Cryptography` | `MachineGuid` | Unique per Windows installation |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | `ProductId` | Windows product/license ID |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | `InstallDate` | Timestamp of OS install |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | `BuildGUID` | Unique build identifier |
| `HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001` | `HwProfileGuid` | Hardware profile GUID |
| `HKLM\SOFTWARE\Microsoft\SQMClient` | `MachineId` | SQM telemetry machine ID |

**These CAN be spoofed from usermode** via registry writes — and Spofniger already handles most of them. However, they are **supplementary** identifiers. EAC relies primarily on hardware-level identifiers (disk, SMBIOS, NIC, TPM).

### 1.10 USB Device History (LOW-MEDIUM)

| Registry Path | What's Stored |
|---------------|---------------|
| `HKLM\SYSTEM\CurrentControlSet\Enum\USB` | All USB devices ever connected |
| `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` | USB storage devices with serials |
| `HKLM\SYSTEM\MountedDevices` | Volume/drive letter mappings |

**Notes:**
- USB device history creates a **persistent fingerprint** of peripherals
- Even if the user formats, the USB history from a fresh install quickly becomes unique
- Spofniger already randomizes some USB entries

### 1.11 Bluetooth Device History (LOW)

| Registry Path | What's Stored |
|---------------|---------------|
| `HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices` | Paired Bluetooth device addresses |

**Notes:**
- Bluetooth device MAC addresses of paired devices are stored
- Can contribute to fingerprinting, but relatively low-priority

---

## 2. Complete HWID Spoofing Checklist

### Priority Levels
- **P0 (Critical):** EAC primary ban identifiers — must spoof at kernel level
- **P1 (High):** Strong fingerprint contributors — should spoof
- **P2 (Medium):** Supplementary identifiers — spoof for completeness
- **P3 (Low):** Minor contributors — nice to have

| # | Identifier | Priority | Kernel Required? | Spofniger Status |
|---|-----------|----------|-----------------|-----------------|
| 1 | Disk serial (ATA_PASS_THROUGH) | **P0** | YES | ❌ Not spoofed (registry only) |
| 2 | Disk serial (STORAGE_QUERY_PROPERTY) | **P0** | YES | ❌ Not spoofed (registry only) |
| 3 | Disk serial (SMART) | **P0** | YES | ❌ Not spoofed (registry only) |
| 4 | SMBIOS System Serial (physical memory) | **P0** | YES | ❌ Not spoofed (registry only) |
| 5 | SMBIOS System UUID (physical memory) | **P0** | YES | ❌ Not spoofed (registry only) |
| 6 | SMBIOS Baseboard Serial (physical memory) | **P0** | YES | ❌ Not spoofed (registry only) |
| 7 | SMBIOS Chassis Serial (physical memory) | **P0** | YES | ❌ Not spoofed (registry only) |
| 8 | NIC Permanent MAC (OID_802_3_PERMANENT_ADDRESS) | **P0** | YES | ❌ Not spoofed (registry override only) |
| 9 | Monitor EDID serial | **P1** | No (registry) | ❌ Not spoofed |
| 10 | TPM EK Certificate | **P1** | YES | ❌ Not handled (only detected) |
| 11 | Volume Serial Numbers | **P1** | No (but better at kernel) | ⚠️ Partial (GUID spoofed, not VBR serial) |
| 12 | GPU ContainerID | **P2** | No | ✅ Spoofed |
| 13 | Machine GUID | **P2** | No | ✅ Spoofed |
| 14 | Product ID | **P2** | No | ✅ Spoofed |
| 15 | Install Date | **P2** | No | ✅ Spoofed |
| 16 | HW Profile GUID | **P2** | No | ✅ Spoofed |
| 17 | Build GUID | **P2** | No | ✅ Spoofed |
| 18 | SQM Machine ID | **P2** | No | ✅ Spoofed |
| 19 | Computer Name | **P2** | No | ✅ Spoofed |
| 20 | EFI Variables/Markers | **P2** | No | ✅ Spoofed |
| 21 | USB Device History | **P3** | No | ✅ Randomized |
| 22 | Bluetooth History | **P3** | No | ✅ Randomized |
| 23 | Windows Telemetry IDs | **P3** | No | ✅ Cleaned |

**Score: 11/23 spoofed, but 0/8 critical (P0) identifiers are properly spoofed.**

---

## 3. Usermode vs Kernel: Why Registry-Only Spoofing Fails

### The Fundamental Problem

```
┌─────────────────────────────────────────────────────┐
│                  EAC Kernel Driver                   │
│                                                     │
│  Sends IOCTLs directly to hardware drivers:         │
│  → PhysicalDrive0 → ATA_PASS_THROUGH → real serial  │
│  → NDIS miniport → OID_802_3_PERMANENT_ADDRESS      │
│  → MmMapIoSpace → physical SMBIOS tables            │
│                                                     │
│  Also reads registry as cross-check:                │
│  → HKLM\...\Enum\SCSI → stored serial              │
│  → HKLM\...\BIOS → cached SMBIOS values            │
│  → HKLM\...\NetworkAddress → MAC override           │
└──────────────────────────┬──────────────────────────┘
                           │
                  ┌────────▼────────┐
                  │  COMPARISON     │
                  │                 │
                  │ If IOCTL serial │
                  │ ≠ registry      │
                  │ serial →        │
                  │ DETECTION!      │
                  └─────────────────┘
```

### Cross-Source Mismatch Detection

This is the most critical detection vector for usermode spoofers. When Spofniger changes a registry value but the hardware IOCTL returns the original value, EAC sees:

| Source | Disk Serial |
|--------|------------|
| Registry (`Enum\SCSI`) | `SPOOF3A7B...` (modified by Spofniger) |
| ATA_PASS_THROUGH IOCTL | `WD-WX42A8...` (real hardware serial) |
| STORAGE_QUERY_PROPERTY | `WD-WX42A8...` (real hardware serial) |
| SMART | `WD-WX42A8...` (real hardware serial) |

**Result:** EAC detects registry tampering. This is WORSE than not spoofing at all because it proves the user is running a spoofer.

### What Needs to Happen

A proper EAC spoofer must operate at **kernel level** and intercept the actual hardware IOCTLs:

1. **Load a kernel driver** (signed, exploited, or via DSE bypass)
2. **Hook disk miniport** dispatch routines to intercept `IRP_MJ_DEVICE_CONTROL`
3. **Hook NDIS miniport** to intercept OID queries
4. **Hook or patch SMBIOS** physical memory reads
5. **Ensure consistency** — every source returns the same spoofed value

---

## 4. EAC Spoofer Detection Methods

EAC doesn't just collect HWIDs — it actively looks for evidence of spoofing. Here's everything it checks:

### 4.1 Driver Forensics

| Detection Method | What EAC Checks | How to Avoid |
|-----------------|-----------------|--------------|
| **PiDDBCacheTable** | Undocumented AVL table that logs every driver ever loaded (name + timestamp). EAC scans this for unknown/suspicious driver names. | Clear the PiDDBCacheTable entry after loading. Struct: `LIST_ENTRY List; UNICODE_STRING DriverName; ULONG TimeDateStamp; NTSTATUS LoadStatus` |
| **MmUnloadedDrivers** | Array of recently unloaded drivers. EAC reads this to find drivers that loaded and unloaded (typical spoofer pattern). | Clear the `MmUnloadedDrivers` array. Use `MmLastUnloadedDriver` to find the count. |
| **KernelHashBucketList** | Hash records of loaded drivers maintained by CI.dll. EAC can enumerate this to find drivers that bypassed normal loading. | Remove entries from this list or avoid having your driver logged here. |
| **\Driver object enumeration** | EAC walks the `\Driver\` object directory looking for suspicious driver objects. | Delete your driver object or rename it to something innocuous. |
| **System thread detection** | EAC enumerates system threads and checks if their start addresses fall within known/legitimate module ranges. Threads from unloaded/unknown modules = detection. | Ensure any threads you create have start addresses within legitimate module ranges, or terminate threads before EAC scans. |

### 4.2 Hypervisor/VM Detection

EAC checks for hypervisors that could be intercepting hardware reads:

| Check | What It Does |
|-------|-------------|
| **CPUID leaf 0x40000000** | Checks for hypervisor brand string (VMware, VirtualBox, Hyper-V, KVM) |
| **CPUID hypervisor bit** | ECX bit 31 of leaf 1 — set if running under a hypervisor |
| **#UD exception test** | Executes a privileged instruction and checks if it raises `#UD` (no hypervisor) or is silently handled (hypervisor present) |
| **TSC timing** | Measures instruction timing with `RDTSC` — VM exits cause measurable delays |
| **MSR reads** | Reads hypervisor-related MSRs that may reveal a hypervisor |
| **SIDT/SGDT/SLDT** | Checks descriptor table addresses for VM-typical ranges |

**Mitigation:** If using a hypervisor-based spoofer, you must hide the hypervisor brand string, mask the CPUID hypervisor bit, handle timing attacks, and ensure #UD exceptions work correctly.

### 4.3 Process & Module Scanning

| Check | What EAC Looks For |
|-------|-------------------|
| **Running processes** | Known spoofer executables, suspicious process names |
| **Loaded DLLs** | Injected DLLs, hooking frameworks (Detours, MinHook) |
| **Window enumeration** | Spoofer GUI windows (FindWindow, EnumWindows) |
| **File system scanning** | Spoofer executables on disk, in common locations |
| **Prefetch files** | `C:\Windows\Prefetch\SPOOFERNAME-*.pf` — Windows creates these for every executed program |
| **AmCache / ShimCache** | `C:\Windows\appcompat\Programs\Amcache.hve` — logs every program ever executed |
| **USN Journal** | NTFS change journal records file creation/modification |

### 4.4 Registry Artifact Detection

EAC can detect spoofing by looking for **artifacts** left by the spoofer itself:

| Artifact | Description |
|----------|------------|
| **Registry modification timestamps** | Windows tracks when each registry key was last written. If SMBIOS registry values were written at an unusual time (not during Windows setup), this is suspicious. |
| **Inconsistent backup values** | If a spoofer creates backup keys (like Spofniger does under `Spofniger_Backup_*`), EAC could scan for these. |
| **Registry value format** | Spofniger generates random hex strings. Real serials have manufacturer-specific formats (e.g., WD serials start with "WD-WX" followed by hex). Random-looking serials are detectable. |
| **Volatile vs persistent keys** | Some spoofers use `REG_OPTION_VOLATILE` keys that don't survive reboot — this is unusual for hardware-related keys. |

### 4.5 Behavioral Detection

| Signal | What EAC Notices |
|--------|-----------------|
| **HWID changes between sessions** | If your disk serial changes between game sessions but your motherboard serial stays the same, it's suspicious. Real hardware changes are rare. |
| **All IDs changing simultaneously** | Real hardware replacements change one component at a time. If everything changes at once, it's a spoofer. |
| **IDs changing to random patterns** | Real serials have recognizable vendor formats. Random hex strings don't match any manufacturer. |
| **Post-ban timing** | If a banned account's PC suddenly gets "new hardware" shortly after the ban, the timing itself is suspicious. |
| **Fresh Windows install indicators** | `InstallDate` changing to very recent, clean USB history, no application history — combined with the above = obvious spoof. |

### 4.6 Network-Level Detection

| Signal | What EAC Checks |
|--------|-----------------|
| **IP address** | Same IP + completely new hardware = suspicious |
| **Account linking** | Multiple banned accounts from the same IP/hardware combination |
| **First-login fingerprinting** | EAC takes a comprehensive hardware snapshot on first connection and stores it server-side |
| **Gradual fingerprint tracking** | EAC may track slow changes to hardware IDs over time to detect intermittent spoofer use |

---

## 5. Kernel Driver Forensics & Artifact Cleanup

### 5.1 PiDDBCacheTable (CRITICAL)

PiDDBCacheTable is an undocumented AVL table maintained by the Windows kernel's shim engine. Every driver that is ever loaded gets an entry:

```c
struct PiDDBCacheEntry {
    LIST_ENTRY     List;
    UNICODE_STRING DriverName;       // e.g., L"\\Driver\\MySpoofer"
    ULONG          TimeDateStamp;    // PE timestamp of the driver
    NTSTATUS       LoadStatus;       // Was the load successful?
    BYTE           _padding[16];     // Shim engine data
};
```

**Cleanup procedure:**
1. Find `PiDDBCacheTable` by signature scanning in `ntoskrnl.exe`
2. Acquire `PiDDBLock` (ERESOURCE guarding the table)
3. Walk the AVL tree looking for your driver's name
4. Remove the node from the AVL tree and the linked list
5. Release the lock

**Important:** EAC started logging this in ~2019. If you load a kernel driver and don't clean this, EAC will see your driver's name.

### 5.2 MmUnloadedDrivers (CRITICAL)

When a driver is unloaded, Windows adds it to the `MmUnloadedDrivers` circular buffer:

```c
struct UNLOADED_DRIVER {
    UNICODE_STRING Name;
    PVOID          StartAddress;
    PVOID          EndAddress;
    LARGE_INTEGER  CurrentTime;
};
```

**Cleanup procedure:**
1. Find `MmUnloadedDrivers` and `MmLastUnloadedDriver` in `ntoskrnl.exe`
2. Walk the array and zero out entries matching your driver
3. Decrement `MmLastUnloadedDriver`

### 5.3 KernelHashBucketList

CI.dll maintains a hash list of drivers for code integrity. Entries here mean Windows has a record of your driver's hash.

**Cleanup:** Walk the list and remove entries with your driver's hash/name.

### 5.4 Event Tracing (ETW)

Windows Event Tracing can log driver loads, registry modifications, and process creation:

| Log | What It Records |
|-----|-----------------|
| `System\Microsoft-Windows-Kernel-PnP` | Driver installation events |
| `System\Microsoft-Windows-FilterManager` | Minifilter driver loads |
| `Security` log | Audit events for registry access |
| ETW real-time sessions | EAC may register its own ETW session for real-time monitoring |

**Cleanup:**
- Clear relevant Event Log entries
- Unregister ETW trace sessions
- EAC may also read ETW directly in kernel mode via `EtwRegisterTraceGuids`

---

## 6. Game-Specific Traces (Rust / Fortnite / Apex)

### 6.1 EAC File Artifacts

| Path | Description | Action |
|------|-------------|--------|
| `C:\ProgramData\EasyAntiCheat\` | EAC cache, certificates, game configs | Delete entirely |
| `C:\Users\<user>\AppData\Local\EasyAntiCheat\` | Per-user EAC data | Delete entirely |
| `C:\Program Files (x86)\EasyAntiCheat\` | EAC service installation | Reinstall fresh |
| `EasyAntiCheat.sys` in `System32\drivers\` | EAC kernel driver cached | Delete and let game reinstall |

### 6.2 Rust-Specific

| Path | Description | Action |
|------|-------------|--------|
| `C:\Users\<user>\AppData\LocalLow\Facepunch Studios LTD\Rust\` | Player data, settings | Delete entirely |
| `Steam\steamapps\common\Rust\` | Game installation | Clean reinstall |
| `Steam\userdata\<steamid>\252490\` | Cloud saves, configs | Delete |
| Registry: `HKCU\Software\Facepunch Studios LTD\Rust` | Unity player prefs | Delete |

### 6.3 Fortnite-Specific

| Path | Description | Action |
|------|-------------|--------|
| `C:\Users\<user>\AppData\Local\FortniteGame\` | Game settings, cache | Delete entirely |
| `C:\Users\<user>\AppData\Local\EpicGamesLauncher\` | Launcher data | Delete and reinstall |
| Registry: `HKCU\Software\Epic Games\` | Epic launcher settings | Delete |

### 6.4 General Traces to Clean

| Artifact | Location | Why It Matters |
|----------|----------|----------------|
| **Prefetch** | `C:\Windows\Prefetch\*.pf` | Records execution of every program, including spoofers |
| **AmCache** | `C:\Windows\appcompat\Programs\Amcache.hve` | Persistent log of all executed programs with SHA1 hashes |
| **ShimCache** | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache` | Application compatibility cache with execution evidence |
| **BAM/DAM** | `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings` | Background Activity Moderator — logs last execution times |
| **RecentFileCache** | `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` | Recently executed programs cache (Win 7/8) |
| **SetupAPI logs** | `C:\Windows\INF\setupapi.dev.log` | Device installation logs — records NIC + disk driver changes |
| **CBS logs** | `C:\Windows\Logs\CBS\CBS.log` | Component Based Servicing logs |
| **WER** | `C:\ProgramData\Microsoft\Windows\WER\` | Windows Error Reporting — crash dumps may contain HWID data |
| **USN Journal** | `$UsnJrnl:$J` on NTFS volumes | File system change journal — records all file operations |

---

## 7. Anti-Detection Best Practices

### 7.1 Spoofer Execution Hygiene

1. **Never run the spoofer while EAC is loaded.** EAC's kernel driver is always monitoring. Spoof before the game/EAC launches, then clean up traces.

2. **Delete the spoofer from disk immediately after use.** Don't leave `spofniger.exe` on your hard drive. EAC scans for known spoofer binaries.

3. **Clean all execution evidence:**
   - Delete Prefetch files: `C:\Windows\Prefetch\SPOFNIGER-*.pf`
   - Clear AmCache entries (requires offline registry editing or specific tools)
   - Clear ShimCache / AppCompatCache
   - Clear BAM/DAM entries
   - Clear Event Logs related to your spoofer

4. **Use unique file names.** Don't use well-known spoofer names. Rename the executable to something innocuous before running.

5. **Don't create obvious registry backups.** Spofniger currently stores backups under `Spofniger_Backup_*` keys — this is a giant red flag. Use encrypted/obfuscated backup storage.

### 7.2 Serial Number Format Realism

Real hardware serials have specific formats. Random hex strings are detectable:

| Component | Real Format Example | Pattern |
|-----------|-------------------|---------|
| WD HDD | `WD-WX42A87B1234` | `WD-WX` + 10 alphanumeric |
| Seagate HDD | `S3T1A2B3` or `ZA12345B` | Model-specific prefix + alphanumeric |
| Samsung SSD | `S4EWNF0M500123K` | `S` + model code + serial digits |
| NVMe SSD | `PHAB1234567890123456` | Manufacturer prefix + long numeric |
| SMBIOS UUID | `a1b2c3d4-e5f6-7890-abcd-ef1234567890` | Standard UUID v4 format |
| MAC Address | `00:1A:2B:3C:4D:5E` | First 3 bytes = OUI (manufacturer) |

**Recommendation:** Generate serials that match the **actual manufacturer's format** for the hardware in the system. Randomizing while maintaining format realism significantly reduces detectability.

### 7.3 MAC Address OUI Consistency

The first 3 bytes of a MAC address are the OUI (Organizationally Unique Identifier) which identifies the NIC manufacturer:

| Manufacturer | OUI Prefix |
|-------------|-----------|
| Intel | `00:1B:21`, `3C:97:0E`, `A4:BB:6D` |
| Realtek | `00:E0:4C`, `52:54:00` |
| Broadcom | `00:10:18`, `C8:B5:B7` |
| Qualcomm/Atheros | `00:03:7F`, `9C:B6:D0` |

When spoofing MAC addresses, use an OUI that matches the NIC vendor actually installed in the system. Using a random OUI or one from a different vendor is detectable.

### 7.4 Timing and Consistency

1. **Don't change IDs every game session.** Pick one spoofed identity and keep it consistent across sessions.
2. **Change IDs only after a ban.** Changing IDs without a ban is suspicious if EAC notices fluctuation.
3. **Maintain cross-source consistency.** Registry values must match IOCTL returns must match WMI output must match SMBIOS physical data.

### 7.5 Driver Security

If developing a kernel driver for proper spoofing:

1. **Sign the driver** properly or use a known DSE bypass (kdmapper, manual mapping via vulnerable driver)
2. **Clean PiDDBCacheTable** after loading
3. **Clean MmUnloadedDrivers** after unloading
4. **Use indirect syscalls** to avoid usermode hooks
5. **Spoof return addresses** on kernel calls (see `driver_reference/spoof_call.h` for the `add rsp, 0x28; ret` gadget pattern)
6. **Don't leave a driver object** in `\Driver\` namespace
7. **Use legitimate driver names** in PiDDBCacheTable to blend in with common drivers that load/unload

---

## 8. Spofniger Current Status & Gaps

### What Spofniger Does Well (Usermode Operations)

| Feature | Status | Notes |
|---------|--------|-------|
| SMBIOS registry values | ✅ Works | Changes cached registry values (SystemSerialNumber, BaseBoardSerialNumber, etc.) |
| Disk serial registry | ✅ Works | Modifies `Enum\SCSI`, `Enum\IDE`, `Enum\NVME` registry entries |
| MAC address (registry override) | ✅ Works | Removes `NetworkAddress` key from NIC subkeys |
| Machine GUID | ✅ Works | Randomizes `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` |
| Product ID | ✅ Works | Randomizes Product ID format |
| Install Date | ✅ Works | Sets to random date in plausible range |
| HW Profile GUID | ✅ Works | Randomizes hardware profile GUID |
| GPU ContainerID | ✅ Works | Randomizes GPU container identifier |
| Volume GUIDs | ✅ Works | Regenerates volume GUID paths in MountedDevices |
| Computer Name | ✅ Works | Generates random computer name |
| EFI/BIOS markers | ✅ Works | Modifies EFI variable registry entries |
| Build GUID | ✅ Works | Randomizes BuildGUID |
| SQM Client ID | ✅ Works | Randomizes SQM machine identifier |
| USB History | ✅ Works | Randomizes USB device entries |
| Bluetooth History | ✅ Works | Randomizes Bluetooth device entries |
| EAC File Cleanup | ✅ Works | Deletes EAC cache and game files |
| Network Flush | ✅ Works | Resets Winsock, flushes DNS |
| Telemetry Cleanup | ✅ Works | Clears telemetry identifiers |
| Trace Cleanup | ✅ Works | Clears prefetch, setupapi logs |
| Backup/Restore | ✅ Works | Full backup before spoofing, restore capability |
| TPM Detection | ✅ Detects | Shows TPM status (but doesn't spoof/disable) |
| Auto-Reboot | ✅ Works | Schedules reboot + post-reboot cleanup task |

### Critical Gaps (Why It Gets Detected by EAC)

| Gap | Severity | Description |
|-----|----------|-------------|
| **No kernel disk serial spoofing** | 🔴 CRITICAL | Registry changes don't affect IOCTL responses. EAC reads hardware directly. |
| **No kernel SMBIOS spoofing** | 🔴 CRITICAL | EAC calls `MmMapIoSpace` to read physical SMBIOS. Registry changes are irrelevant. |
| **No kernel NIC MAC spoofing** | 🔴 CRITICAL | `OID_802_3_PERMANENT_ADDRESS` returns the burned-in MAC regardless of registry. |
| **Cross-source mismatch** | 🔴 CRITICAL | Registry shows spoofed values, IOCTL shows real values → DETECTION (worse than not spoofing). |
| **No monitor EDID spoofing** | 🟡 HIGH | Monitor serial number is not touched at all. Persistent identifier. |
| **No TPM spoofing/blocking** | 🟡 HIGH | TPM EK cert is read but not spoofed or blocked. |
| **Backup registry keys contain "Spofniger"** | 🟡 HIGH | `Spofniger_Backup_*` keys are scannable evidence of spoofer use. |
| **No AmCache/ShimCache cleaning** | 🟠 MEDIUM | Execution evidence of the spoofer remains in Windows forensic databases. |
| **Random serial format** | 🟠 MEDIUM | Generated serials don't match real manufacturers' format patterns. |
| **No volume serial (VBR) spoofing** | 🟠 MEDIUM | Only Volume GUIDs are spoofed, not the actual filesystem serial numbers. |

---

## 9. Priority Implementation Roadmap

### Phase 1: Critical Kernel Development (Required for EAC Bypass)

These are **non-negotiable** for bypassing EAC HWID bans:

1. **Develop a kernel driver** that can:
   - Load via manual mapping or a vulnerable signed driver (e.g., `iqvw64e.sys` from Intel, `capcom.sys`, or similar)
   - Clean PiDDBCacheTable and MmUnloadedDrivers after loading

2. **Hook disk miniport IRP handler:**
   - Find the disk device stack (e.g., `\Device\Harddisk0\DR0`)
   - Swap `IRP_MJ_DEVICE_CONTROL` dispatch routine
   - Intercept `IOCTL_ATA_PASS_THROUGH` → modify serial bytes in output buffer
   - Intercept `IOCTL_STORAGE_QUERY_PROPERTY` → modify `STORAGE_DEVICE_DESCRIPTOR` serial
   - Intercept `SMART_RCV_DRIVE_DATA` → modify identify buffer serial

3. **Hook SMBIOS access:**
   - Intercept `MmMapIoSpace` calls or patch the SMBIOS physical memory region
   - OR: Hook `NtQuerySystemInformation(SystemFirmwareTableInformation)`
   - Return modified SMBIOS with spoofed serials/UUID

4. **Hook NDIS miniport:**
   - Intercept OID queries for `OID_802_3_PERMANENT_ADDRESS`
   - Return spoofed permanent MAC address

### Phase 2: High Priority Improvements

5. **Add monitor EDID spoofing:**
   - Enumerate `HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY`
   - Modify the binary `EDID` value in each monitor's `Device Parameters`
   - Recalculate the EDID checksum (byte 127 = 256 - sum of bytes 0-126)

6. **Add TPM mitigation:**
   - At minimum: hook TPM-related API calls and return "not present"
   - Better approach: block IOCTL to `\\.\TPM` device at kernel level

7. **Fix backup key naming:**
   - Don't use `Spofniger_Backup_*` — use obfuscated/encrypted registry paths
   - Or store backups in an encrypted file instead of obvious registry keys

8. **Add realistic serial generation:**
   - Detect the actual NIC/disk/SMBIOS manufacturers
   - Generate serials matching the real manufacturer's format

### Phase 3: Medium Priority Cleanup

9. **Add AmCache cleaning:**
   - Parse `Amcache.hve` and remove entries for the spoofer executable
   - This is a registry hive file — requires offline parsing or direct registry manipulation

10. **Add ShimCache / AppCompatCache cleaning:**
    - Clear entries from `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`

11. **Add BAM/DAM cleaning:**
    - Clear entries from `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings`

12. **Volume VBR serial spoofing:**
    - Write new serial directly to the volume boot record sector
    - Use raw disk access to modify bytes 67-70 of NTFS VBR (serial number)

### Phase 4: Stealth & Polish

13. **Process name randomization** — randomize the spoofer exe name before launch
14. **Memory encryption** — encrypt spoofer's memory while resident
15. **Anti-debug** — basic anti-debugging to prevent EAC from analyzing the spoofer if running simultaneously
16. **Scheduled cleanup** — auto-delete the spoofer executable after reboot via scheduled task
17. **ETW cleanup** — clear relevant Event Tracing logs

---

## Appendix A: EAC Kernel Driver Architecture Summary

```
EasyAntiCheat.sys
├── Initialization
│   ├── DriverEntry → set up dispatch routines
│   ├── Register minifilter (file system monitoring)  
│   ├── Register object callbacks (process/thread protection)
│   └── Create communication device (\Device\EasyAntiCheat)
│
├── HWID Collection (runs on game launch)
│   ├── Disk Serials
│   │   ├── IOCTL_ATA_PASS_THROUGH to PhysicalDrive0-N
│   │   ├── IOCTL_STORAGE_QUERY_PROPERTY
│   │   └── SMART_RCV_DRIVE_DATA
│   ├── SMBIOS
│   │   ├── Read physical address from registry
│   │   └── MmMapIoSpace → parse SMBIOS tables
│   ├── Network
│   │   └── OID_802_3_PERMANENT_ADDRESS via NDIS
│   ├── Monitor
│   │   └── EDID from registry/SetupDi
│   ├── TPM
│   │   └── TBS interface → EK certificate
│   └── Software IDs
│       └── MachineGuid, ProductId, etc. from registry
│
├── Integrity Monitoring
│   ├── PiDDBCacheTable scanning
│   ├── MmUnloadedDrivers scanning  
│   ├── System thread enumeration
│   ├── Process/module scanning
│   └── Hypervisor detection (CPUID, #UD, timing)
│
├── Communication
│   ├── Encrypt HWID packet
│   ├── Send to EAC servers via HTTPS
│   └── Receive ban/allow decision
│
└── Protection
    ├── ObRegisterCallbacks (protect game process)
    ├── Minifilter (protect game files)
    └── Self-protection (prevent unloading)
```

## Appendix B: IOCTLs That Must Be Hooked

| IOCTL | Code | Device | Purpose |
|-------|------|--------|---------|
| `IOCTL_ATA_PASS_THROUGH` | `0x4D02C` | `\Device\HarddiskN` | Raw ATA command passthrough → disk serial |
| `IOCTL_STORAGE_QUERY_PROPERTY` | `0x2D1400` | `\Device\HarddiskN` | Storage device descriptor → serial offset |
| `SMART_RCV_DRIVE_DATA` | `0x7C088` | `\Device\HarddiskN` | SMART identify → serial |
| `IOCTL_NDIS_QUERY_GLOBAL_STATS` | `0x170002` | Network adapter device | NDIS OID query → permanent MAC |
| `IOCTL_DISK_GET_DRIVE_GEOMETRY` | `0x70000` | `\Device\HarddiskN` | Disk geometry (for fingerprinting) |
| `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` | `0x560000` | Volume device | Volume-to-disk mapping |

## Appendix C: Registry Paths EAC Reads

### Hardware Identifiers
```
HKLM\HARDWARE\DESCRIPTION\System\BIOS\SystemSerialNumber
HKLM\HARDWARE\DESCRIPTION\System\BIOS\BaseBoardSerialNumber  
HKLM\HARDWARE\DESCRIPTION\System\BIOS\SystemProductName
HKLM\HARDWARE\DESCRIPTION\System\BIOS\BIOSReleaseDate
HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port X\Scsi Bus X\Target Id X\Logical Unit Id 0\SerialNumber
HKLM\SYSTEM\CurrentControlSet\Enum\SCSI\...\...\FriendlyName
HKLM\SYSTEM\CurrentControlSet\Enum\IDE\...\...\FriendlyName
HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\XXXX\NetworkAddress
HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\...\...\Device Parameters\EDID
```

### Software Identifiers
```
HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductId
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\BuildGUID
HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001\HwProfileGuid
HKLM\SOFTWARE\Microsoft\SQMClient\MachineId
HKLM\SYSTEM\MountedDevices\*
```

### Forensic Locations
```
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache\AppCompatCache
HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>
```

---

## Appendix D: Detection Risk Matrix

| Scenario | Detection Risk | Explanation |
|----------|---------------|-------------|
| No spoofing | ⬛ Banned | Original HWIDs on file → instant re-ban |
| Registry-only spoof (current Spofniger) | 🟥 Very High | Cross-source mismatch detected → flagged as spoofer user |
| Kernel spoof (disk only) | 🟧 High | Other unspoofed identifiers (SMBIOS, NIC, EDID) still match banned profile |
| Kernel spoof (disk + SMBIOS + NIC) | 🟨 Medium | Monitor EDID, TPM, and behavioral analysis may still catch |
| Full kernel spoof + EDID + TPM block | 🟩 Low | All hardware IDs spoofed consistently, minimal detection surface |
| Full spoof + artifact cleanup + realistic serials | ✅ Minimal | Best achievable without hardware replacement |
| Hardware replacement (new SSD + NIC) | ✅ Clean | Physical hardware change = genuinely different IDs |

---

*Document generated from EAC kernel driver analysis, spoofer audit findings, community research, and public reverse engineering documentation.*
