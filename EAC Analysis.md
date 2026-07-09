# Easy Anti-Cheat — EOS (Kernel + User-Mode) — Technical Reference

This document is for **defensive research, authorized auditing, and academic reverse engineering**. It organizes (1) **facts observed** from a specific `EasyAntiCheat_EOS.sys` image in IDA, and (2) **capability and detection surfaces** that match the architecture of Epic/EOS-integrated EAC: kernel driver, usermode service/dll, and game process integration.

**Legend**

| Tag | Meaning |
|-----|--------|
| **OBS** | Directly supported by strings, imports, or structure visible in the **current** IDA IDB. Subsections say whether **`.sys`**, **`.exe`**, or **both** were used. |
| **TYP** | Consistent with public documentation, industry practice, and EAC’s stated role (not guaranteed to match every build) |

---

## 0. Table of contents

| Section | What it covers |
|---------|----------------|
| [§1–2](#1-observed-build-identity-this-idb--obs) | This exact driver: hashes, **OBS** strings, what the PE actually imports |
| [§0.1](#01-why-the-first-version-of-this-doc-felt-thin) | **Why** static `.sys` analysis cannot list “everything EAC detects” |
| [§2.7+](#27-where-the-full-picture-comes-from-not-just-the-sys) | **Information map** — which files hold URLs, rules, and scans |
| [§3–8](#3-architecture-overview--typ-eac--eos) | Architecture, kernel / user / internal / external, networking |
| [§4](#4-kernel-mode-detection-and-telemetry-surfaces) | Kernel detection surfaces (also see **Part II** for a consolidated master list) |
| [Part II](#part-ii-what-eac-class-clients-typically-observe-typ) | **Long-form TYP** + [§II.8 `EasyAntiCheat_EOS.exe` **OBS**](#ii8) (telemetry URLs, HTTP stack, imports) |
| [§10 + Appendices](#10-how-to-push-this-idb-further-concrete) | IDA/ETW steps, glossary, **Appendix A** (`.sys`), **Appendix B** (`.exe`) |

---

## 0.1 Why the first version of this doc “felt thin”

**The file was honest, not small on purpose to hide things.** A single packed kernel driver is **designed** so you **cannot** get:

- A plain-text list of **banned process names** or **signatures** (those are **hashed, encrypted, or in usermode**).
- The **full** list of **cloud endpoints** and **JSON field names** (usually in `EasyAntiCheat_EOS.exe` and game + EOS code, with TLS in front).
- The **server-side** rules, ML models, or **per-game** toggles (never shipped in the client).

What you **can** do is combine **(A)** this driver’s **OBS** facts, **(B)** the long **TYP** sections below (how Windows + industry-standard ACs work), and **(C)** analyzing **usermode** EAC + **your** game’s EOS build — that’s when the doc “fills out.”

**Part II** (below) is the expansion: it does **not** add fake **OBS** items; it adds **depth** and **structure** so expectations match reality.

---

## 1. Observed build identity (this IDB) — **OBS**

| Field | Value |
|-------|--------|
| On-disk path (IDA metadata) | `C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.sys` |
| Image base | `0x140000000` |
| Image size | `0x25A7000` |
| File size | `0x2558610` |
| MD5 | `5e24c2f5c8ffca3375122809cbf43110` |
| SHA256 | `89b8df395b4a6ae2768ea1d10c1016ab5f2479c55312b4fc39b0ede13fa41136` |
| CRC32 | `0x49F46BAF` |

*Different game installs and updates ship different driver hashes. Treat this as one snapshot, not a universal fingerprint.*

---

## 2. What the driver binary *shows* statically — **OBS**

### 2.1 Imports

- **Only named import in the PE import table:** `FLTMGR.SYS` → `FltRegisterFilter`  
  *Implication:* the driver registers a **file-system minifilter** (I/O to volumes/paths, open/write/rename, etc.).

- **All other kernel APIs** are not visible as normal imports. **TYP** pattern: they are resolved at runtime (hashed name lookup against `ntoskrnl` / `fltmgr` / `hal` exports, or similar), which is standard for protected anti-cheat and packers.

### 2.2 Section names (packer / VM)

- **OBS:** section names `HyperFast1` … `HyperFast4` appear in the image (EAC’s internal packer/VM-style layout).  
  *Implication:* **large parts of the logic are not meant to be read as a flat, obvious call graph in IDA**; control flow and string decryption live in these regions.

### 2.3 Entry and control flow

- **OBS:** `DriverEntry` at `0x14017D5F8` chains into a stub that (via a thunk) dispatches into **heavily obfuscated / virtualized** code (decompiler shows `jmp` through a VM-style dispatcher, e.g. into high-image-range addresses).  
- **OBS:** Stack cookie / security cookie init near entry (`~security_cookie` pattern).

### 2.4 Plaintext strings (non-exhaustive, what survived packing)

| Address | String / path |
|---------|----------------|
| (var) | Oodle compression sources under build path: `D:\devel\Projects\eac\Client\Common\3rd_party\OodleDataCompression\...` (multiple `.cpp` files) |
| (var) | Oodle symbols: `oo2::OodleLZ_Decompress`, `oo2::Oodle_Core_Malloc_Failed` |
| (var) | Oodle assert string: `threadPhase == OodleLZ_Decode_ThreadPhase1 \|\| threadPhase == OodleLZ_Decode_ThreadPhase2` |
| `0x14020cf0c` | `FLTMGR.SYS` |
| `0x14020c25c` (UTF-16) | `EasyAntiCheat_EOS\` (path component) |
| `0x1401e43f0` | `Spec ID Event03` (likely internal event / spec identifier string) |
| `0x1401dc19a` | `gameid=` (key prefix for a query string or config line) |
| (fragmented a_* globals) | Windows certificate / trust pipeline fragments: e.g. `WintrustCertificateTrust`, `softpubCheckCert`, `softpub` / `softpub...` variants, `AuthRoot`, `FlightRoot`, `rustedAppRoot`, `s\SOFTWARE\Microsoft\SystemCertificates\%s\Certificates\`, `Wintrust` chain pieces, `WinVerify`-style naming built from small string chunks |

**Interpretation (OBS + TYP):** the driver (or a linked module) **validates code signing / cert chains** using Windows trust store paths and Wintrust/Softpub-style verification — typical for: game binaries, EAC’s own files, and **third-party drivers/DLLs** the anti-cheat cares about.

### 2.5 Oodle compression — **OBS**

- Oodle (RAD Game Tools / Epic) is embedded.  
- **OBS (codec / mode name strings in the binary, from Oodle’s naming scheme):** includes labels such as `Kraken`, `Leviathan`, `Mermaid`, `Selkie`, `Hydra`, `Bitknit`, `Lamsub` / `Sub`, `Lzh` / `Lzhlw` / `Lznib` / `Lza` / `Lzna` / `Lzb16` / `Lzh`, `Lznib`, `Lzhlw`, `Lzblw`, `Raw`, `Fast` / `Veryfast` / `Superfast` / `Normal`, `Optimal1`..`Optimal5`, `Hyperfast1`..`Hyperfast4` (in addition to the section names `HyperFast1`..`4`), `Identity`, `Default`, `False`, `None`, `TooHigh`, `BadChunkType`, `Aggressive`, `Disable`, `o1` (`aO1`), and chunk-type / decode paths like `oo2::NewlzDecode`, `oo2::NewlzhcDeco` (naming in globals `aOo2NewlzDecode`, `aOo2NewlzhcDeco`, `aNewlzChunkType`, `aNewlzfChunkTyp`, `aNewlzhcChunkTy`, `aMultiarraySDD`, etc.), plus the explicit symbols `oo2::OodleLZ_Decompress`, `oo2::Oodle_Core_Malloc_Failed` and the build paths under `D:\devel\Projects\eac\Client\Common\3rd_party\OodleDataCompression\...`.
- **TYP / logical:** compressed blobs may include: telemetry batches, config, report payloads, or large static tables. It does *not* by itself mean “all strings are in Oodle”; it means **some bulk data is Oodle-compressed** using **Oodle 2** family codecs.

### 2.5a Control Flow Guard (compiler) — **OBS**

- Global slots for `__guard_check_icall_fptr`, `__guard_dispatch_icall_fptr`, `__guard_xfg_*`, `__castguard_check_failure_os_handled_fptr` appear in the IDB.  
- **TYP:** Microsoft **CFG / XFG** in the build reduces trivial call-target hijacks; combined with the packer, this raises the bar for hooking the driver in-place.

### 2.6 What static analysis *does not* give you (honest)

- **OBS:** the driver does **not** yield a long list of process names, cheat signatures, or syscall hooks as plain C strings.  
- **TYP:** those artifacts are usually **runtime-decrypted, hashed, or only present in the usermode `EasyAntiCheat_EOS` service / user-mode module** and/or **server-side** rulesets.

**Practical note:** to extract “everything,” combine **this document** with **live debugging**, **usermode module analysis** (`EasyAntiCheat_EOS.exe`, shipped DLLs), and **ETW / minifilter / Ob callback tracing** on a test machine.

### 2.7 Where the full picture comes from (not just the `.sys`)

| Source | What you can learn | Typical “detection” richness |
|--------|--------------------|-----------------------------|
| **`EasyAntiCheat_EOS.sys`** (this IDB) | Packer, minifilter, Oodle, cert plumbing, a few **OBS** keys (`gameid=`, `Spec ID…`) | **Low** for named cheats / API lists — by design |
| **`EasyAntiCheat_EOS.exe` / service** | Imports (`WinHttp`, `WinINet`, crypto), **HTTP host paths**, service dispatch, file/registry ops, child processes | **High** for **how** the client reports |
| **DLL injected or loaded in the game** | Strings, `virtualalloc`-heavy regions, which exports get hooked, render API usage | **High** for **in-process** policy |
| **Game + EOS** | Product IDs, session tokens, analytics hooks | **Medium** (identity + entitlements) |
| **Server** | *Nothing* without authorization — infer **behavior** (ban timing, error codes) | **N/A** for complete rules |

*If the earlier doc felt like “not enough,” the missing 80% is almost always here: **usermode + game**, not a bigger `.id0` of the same driver.*

---

## 3. Architecture overview — **TYP** (EAC + EOS)

| Layer | Components | Role |
|-------|------------|------|
| Kernel | `EasyAntiCheat_EOS.sys` | Minifilter, integrity, kernel object/process/thread view, driver/module enumeration, **OBS:** cert/trust work |
| User service | `EasyAntiCheat_EOS.exe` (or similarly named) | Launches/updates driver, **IPC to kernel**, **network to Epic/EAC backends**, usermode scans |
| Injected (game) | EAC usermode DLL in game process | In-process checks, game-specific hooks, communication with service |
| Game | Title binary | **EOS** integration for identity/session; EAC enforces client integrity for that build |

**EOS** adds: Epic account linkage, entitlements, and online services — *ban and trust decisions* are still driven by EAC + game backend, not only EOS.

---

## 4. Kernel-mode: detection and telemetry surfaces

### 4.1 File-system minifilter — **OBS** (import) + **TYP** (behavior)

- **FltRegisterFilter** registers callbacks for:
  - File **create** (open) — new executables, DLL drops, renames into game or EAC dirs.
  - **Write** to protected binaries.
  - **SetInformation** (delete, rename) on sensitive paths.
- **TYP / flags:** writing into game directory from unknown processes; replacing `EasyAntiCheat_EOS.sys` or EAC usermode files; **DLL injection via dropping a file and loading**; suspicious `.sys` staging.

**Research angle:** in IDA, find the `FLT_FILTER_REGISTRATION` / `FltRegisterFilter` call site after deobfuscation; list **instances** and **pre/post operations** (IRP major codes, altitude).

### 4.2 Process create notify — **TYP**

- `PsSetCreateProcessNotifyRoutine(Ex)`: every process start — parent PID, image path, command line (where available on modern Windows), and correlation with the protected game.
- **Flags of interest to AC:**  
  - Debugger-adjacent parents (`*dbg*`, script hosts launching suspicious children).  
  - Loaders with command lines pointing at `*.dll` reflectively.  
  - PPL / protected process edges (rare, game-dependent).

### 4.3 Thread create notify — **TYP**

- `PsSetCreateThreadNotifyRoutine`: new threads, especially:
  - **Start address** in **unbacked** memory (manual map) vs legitimate module.  
  - Remote thread creation from another process (classic external inject).

### 4.4 Image load notify — **TYP**

- `PsSetLoadImageNotifyRoutine`: every **DLL/sys** map.
  - Whitelist: Microsoft, Epic, game publisher, known third-party.  
  - **Unsigned** or **wrong-signer** modules into game or system critical paths.  
  - **No file on disk** for the backing section (suspicious VAD) — *manual map indicator*.

### 4.5 Object (handle) callbacks — **TYP**

- `ObRegisterCallbacks` on process/thread types:
  - **Strip** or **audit** `PROCESS_*` and `THREAD_*` rights to the game from untrusted programs (VM read/write, get/set context, etc.).  
- **Effect on external tools:** “Open process” to read game memory is **high-visibility** even if the open eventually fails.

### 4.6 Kernel object namespace / driver stack — **TYP**

- Enumeration of:
  - `\Driver\` object directory (loaded drivers)
  - Filter manager state, volume attachments
- **Unloaded driver list** (`MmUnloadedDrivers`) and **PiDDB / hash bucket** style lists — mappers that load unsigned code leave **historical** artifacts unless cleaned (research topic, volatile across Windows builds).

### 4.7 Memory integrity and execution surface — **TYP**

- **Self-integrity:** CRC/hash or encrypted checks over EAC’s own `.text` / critical regions (driver + usermode components). **Patching EAC** = high risk.
- **Kernel code integrity (CI) / DSE / HVCI (system policy):** queried from usermode or kernel. **BCD** flags (`testsinging`, `nointegritychecks`, `debug`) and **Test signing** are strong signals.
- **Hypervisor presence:** `CPUID` hypervisor bit, `CPUID.40000000` vendor string, **timing** of `CPUID` / `RDTSC`, idtr/gdtr anomalies — used to detect VMs and **some** hypervisor-based cheats. **TYP** for EOS-titles: some refuse to start under hypervisor; policy varies by game.

### 4.8 Hardware / firmware IDs — **TYP** (also partially correlates with **OBS** cert/ machine identity work)

- **SMBIOS** (board serial, UUID, product name, vendor).  
- **Storage:** disk serial, volume IDs, controller IDs (via `IOCTL_STORAGE_*` family).  
- **NIC:** **permanent** hardware MAC (not just current spoofed if OID supported).  
- **TPM** endorsement key / attestation (where available).  
- **GPU and monitor EDID** (varies; often usermode path).

*These feed **account/device bans** and risk scoring, not just “in-match” flags.*

### 4.9 Kernel memory scanning — **TYP**

- Walk **VADs** in the game process: `MEM_PRIVATE` + **PAGE_EXECUTE_READWRITE** is a classic manual-map / JIT-cheat tell (not alone, but a risk factor).  
- **Pattern / hash** of executable regions; comparison to expected module code hash at load.  
- **.text** integrity for loaded modules: inline detours, hooks, patched import tables.

### 4.10 Debug / single-step / HW breakpoints — **TYP**

- On threads attached to the game, debug registers `DR0`–`DR7` and debug port fields can be inspected.  
- Kernel debugger: `KdDebuggerEnabled` / Kd block.

### 4.11 Syscall / IDT / GDT / MSRs (advanced) — **TYP**

- Validate `LSTAR` / `SYSENTER` target within expected `nt` ranges (detect classic syscall hook templates).  
- `CR0.WP`, `CR4` SMEP/SMAP/CET, UMIP: sanity vs expected OS configuration.

### 4.12 WFP, NDIS, and raw packet paths — **TYP**

- Some titles ship **WFP (Windows Filtering Platform)** callout drivers or use **BFE**-approved filters for **anti-tamper** of network (rare, game-specific). EAC’s **this** `EasyAntiCheat_EOS.sys` snapshot only **OBS**-shows `FltRegisterFilter` (filesystem), not a second driver for WFP in the *same* image — *network* enforcement is more often in **usermode** (TLS to Epic) + **server** validation, plus **any game-specific** network stack.  
- **Kernel cheat** traffic on the **same** machine: still subject to **driver** and **process** policy; if a cheat **driver** tampers with **NDIS** or **IP** filters, that driver must load and is visible to module enumeration.  
- **P2P** / **packet** manipulation cheats: may be detected as **inconsistent** state vs server simulation (**server-side** AC), not only client-side.

### 4.13 Certificate validation (this build) — **OBS** + **TYP**

- **OBS:** fragmented and full strings for **Wintrust / Softpub** and **certificate store** registry path patterns under `SOFTWARE\Microsoft\SystemCertificates\...`  
- **TYP use cases:**
  - Validate game and EAC binaries.  
  - Validate **drivers** and **suspicious** DLLs on disk.  
  - Distinguish **signed** vs **unsigned** and **untrusted** publisher.  
- **Implication for third-party code:** *lack of* Authenticode, **revoked** or **untrusted** roots, **catalog vs embedded** signature mismatches, can all be reported.

---

## 5. User-mode: `EasyAntiCheat_EOS` service / `.exe` — **TYP** (and partial **OBS** for string `gameid=`)

| Area | What gets examined |
|------|--------------------|
| **Service lifecycle** | Installs/updates driver, restarts on boot, re-verifies game files, talks to EAC cloud |
| **Process list** | Blacklisted and graylisted tools: debuggers, memory editors, **known injectors** (heuristic, not just names) |
| **Windowing** | Window title/class of overlay / cheat UIs, sometimes generic “topmost + WS_EX_LAYERED + hit-test” heuristics |
| **File system (usermode)** | Scans of game and EAC directories, optional full-disk **hash** of known bad files |
| **Network** | TLS to Epic/EAC endpoints; **certificate pinning** is common; payload often **Oodle-compressed** pieces (**OBS** Oodle in driver suggests shared codec stack) |
| **Auto-start** | Scheduled tasks, service entry, re-install if tampered — tampering is a **trust hit** |
| **EOS** | `gameid=` fragment (**OBS**) correlates with **game/product** identification in config or report URL/query |

#### Input, graphics capture, and overlays — **TYP**

- **`SetWindowsHookEx`** (low-level keyboard/mouse) installed globally or into the game thread — abnormal for games; often used by macros and aimbots. The **service** can enumerate hook chains or use **event** tracing; **user-mode** also inspects `GetModuleFileName` of the module that set the hook.  
- **Raw input / DirectInput / XInput** detours: indirect; pattern scans in the game process target known hook stubs.  
- **DXGI / D3D11 / D3D12**: `Present`, `Present1`, `ResizeBuffers`, swap chain vtables — high-value internal hook sites; integrity checks and **vtable** / **trampoline** detection apply. **External** overlays may use **DWM** / separate swap chain; still visible as **a window** (class, style, z-order) and as another process *reading* the game (see handle / duplication below).  
- **Desktop / DXGI duplication** (`IDXGIOutputDuplication`): requires permissions and a **visible** or **grabbable** frame path; anti-cheat may correlate **duplication clients** with suspicious processes.  
- **GDI** `BitBlt` from desktop: noisy (timing, DWM composition); still sometimes fingerprinted (process making **large** GDI read rates toward the **game** rect).

**“External” cheat (separate process):** the service and kernel can still “see”:
- The **process** and **windows** and **signed** image.  
- Attempts to **open a handle** to the game.  
- **File drops** and **load events** of suspicious DLLs.  
*They do *not* need in-game code execution to *observe* a noisy external that touches the process handle namespace or installs a driver.*

---

## 6. User-mode: injected DLL in the game (internal) — **TYP**

| Mechanism | Why EAC cares |
|-----------|----------------|
| `LoadLibrary` of unknown DLL into game | Image load + signature |
| **Manual map** (no LDR entry) | Image notify + VAD/section anomalies |
| **IAT / inline hooks** in game or system DLLs | .text / import integrity |
| **VMT / vtable** hooks in d3d11/ DXGI / D3D12, **Present**, **WMI**, **XInput** | Known hook sites; pattern scans |
| **Direct syscalls** from usermode | Unusual call sequences (heuristic) |
| **TLS / early entry** (DllMain) | Execution before “normal” game init |

**Internal** exposes **maximum surface** to EAC: same process as the game, same address space for scanning and integrity checks.

---

## 7. “External” vs “internal” — what actually matters to detectability

| Model | Advantages for attacker | What EAC can still do |
|-------|------------------------|------------------------|
| **External** (no game DLL) | No LDR `LoadLibrary` of cheat DLL into game | **Kernel + service** see process, open attempts, file drops, **kernel drivers**, and **usermode** handle tricks if they require privileges |
| **Internal** (DLL in game) | Direct rendering / memory access in-process | **Maximum**: integrity, patterns, **hooks**, **VADs**, and **tight** timing with the game’s own code |

*Neither is “invisible.”* **TYP:** risk scoring combines **kernel signals + usermode signals + server-side** ML / reputation.

---

## 8. Network, reporting, and ban latency — **TYP**

- Reports are **batched and encrypted**; **ban waves** are common (silent accumulation).  
- **String `Spec ID Event03` (OBS):** may label a **class of report / telemetry** in the protocol. Map it by tracing the usermode binary that serializes the report.  
- **Oodle (OBS):** likely compresses **large** event blobs; exact schema is in usermode and server, not the `.sys` alone.

---

## 9. High-signal “things that often trip anti-cheat” (checklist) — **TYP** (educational)

*Use only on systems and accounts you own, with legal authorization.*

### 9.1 System / policy

- Test signing, disabled DSE, debug boot, **kernel debugging** enabled, **Disable Driver Signature** style hacks  
- **Hyper-V / WSL2 / VBS** when the game policy forbids virtualization  
- Corrupting EAC files or the **service** binary

### 9.2 Kernel

- **Unsigned** or **known-vulnerable** signed drivers (BYOVD) used for cheat (signature reputation + backend lists)  
- Unmapped or mis-linked driver objects from manual mapping tools  
- Obvious **pool** tags / **big** allocations from unknown drivers

### 9.3 User-mode, external

- **ReadProcessMemory** / **OpenProcess** patterns from non-game, non-MS-signed tools  
- Overlays: **suspicious window classes** / topmost + click-through, known cheat UIs  
- Piping screen capture / GDI / DXGI duplication from a suspicious process (heuristic, game-dependent)

### 9.4 User-mode, internal

- RWX private regions; manual maps without LDR  
- **Hooks** on `d3d11!Present`, `dxgi`, `kernel32`, `ntdll` in the **game** process  
- **Modified** `EasyAntiCheat` modules in memory

### 9.5 Identity

- Reinstalling the game on the **same** HWID / TPM / disk serial — some bans are **device-level**

---

## 10. How to push *this* IDB further (concrete)

1. **Deobfuscate** or use **dynamic** tracing: breakpoint `FltRegisterFilter`, log filter **name, altitude, callbacks**.  
2. **Cross-reference** Oodle symbol addresses → see **who** calls decompression; follow buffers into **parsers** (may reveal **event** structures).  
3. **Rebuild** split strings: follow xrefs to `aWintrust...`, `aAuthRoot`, `gameid=` in **user** and **kernel** — often IDAPython scripts help concatenate `a_` cells.  
4. **Pair analysis:** same machine, open `EasyAntiCheat_EOS.exe` and **injected** umod DLL; search `gameid=`, `Spec ID`, and TLS/HTTP endpoints.  
5. **ETW:** Microsoft-Windows-WinINet, WinHTTP, minifilter, process provider — correlate with actions (launch game, connect match).

6. **Corpus diff:** on each EAC update, hash the **entire** `EasyAntiCheat_EOS` install dir and `diff` new strings/imports between versions — detection **changes** show up as deltas.

7. **Game swap:** the same EAC build used by **two** titles in your lab — if both share a usermode component, the **only** differences in strings/config often isolate **title-specific** vs **EAC-core** behavior.

---

## Part II — What EAC-class clients typically observe (**TYP**)

*This part is the “longer answer” the original doc condensed. It is still **TYP** unless a row says **OBS** — it describes **industry-standard** and **architecturally necessary** client-side surfaces for a kernel+service anti-cheat on Windows, not a leaked internal EAC design doc.*

### II.0 One-sentence model

EAC (like peers in its class) combines **(1) kernel visibility** (what’s loaded, who opens handles, which files are touched, memory layout), **(2) usermode heuristics** (processes, windows, files, optional integrity walks), and **(3) server correlation** (behavioral stats, device/account reputation). **No single file** in the client contains the full ruleset for (3).

### II.1 Master mechanism list (Windows / client-side) — **TYP**

**Process & thread model**

- **Process** creation notification — parent, image path, command line, flags.
- **Thread** create — start address vs module list (detect **foreign** or **unbacked** code).
- **Image load** — every DLL and driver mapping; **full path** and (often) **Authenticode** verification path for disk files.
- **Object callbacks** on process/thread **handles** — strip or log `PROCESS_VM_*`, `THREAD_*_CONTEXT`, etc.
- **Job objects**, **suspended** process state, and **PPL** edges (varies by OS build and game).

**Memory & execution**

- **VAD** walks — private vs mapped, **PAGE_EXECUTE_*** combinations, size anomalies.
- **Page protection** flips to **RWX** in suspicious regions; guard pages + exceptions used by some **hook** techniques.
- **PE header** present for “floating” code vs proper `SEC_IMAGE` mapping.
- **Trampoline** / **IAT** / **EAT** / **GOT**-style detours; **.text** hash vs on-disk.
- **Hardware breakpoints** (`DR*`) and **debug** flags on **game** threads.
- **Kernel’s own** EAC code **integrity** (self hash over driver sections).

**Files & config**

- **Minifilter** (here **OBS:** `FltRegisterFilter`) — pre/post on create/read/write/close/setinfo for **game and EAC paths**, sometimes broader.
- **Install dir** and **%ProgramData%** or **%LocalAppData%** EAC islands — file **existence, hash, tamper** detection.
- **BCD** / **firmware** / **test signing** / **DSE** state via **usermode** or kernel **CI** info classes.

**Devices & identity**

- **SMBIOS**, **TPM** presence/attestation (where used), **disk** and **volume** serials, **MAC** and **permanent** NIC id.
- **GPU** / **display** (EDID) — variable by title.
- **Controller** and **rare** peripheral enumeration (varies; often low weight).

**Code signing & trust (ties to **OBS** cert strings in driver)**

- **WinVerifyTrust** / **catalog** vs embedded signature.
- **Certificate chain** to known roots; **revocation** and **untrusted** publisher handling.
- **Driver** and **DLL** on disk: signed vs not; **mismatch** with memory image.

**Execution environment**

- **VM / hypervisor** heuristics: **CPUID** leaf 0x40000000, **hypervisor bit**, **timing** (`RDTSC` / `CPUID` latency), **idtr**/**gdtr** oddities, **KUSER_SHARED_DATA** / known VM artifacts in **registry** and **device tree**.

**User-mode–only (service / in-game) —** **TYP**

- **Module list** in each relevant process, **GetModuleFileName** for suspicious modules, **GetProcAddress** hot spots.
- **Window** enumeration: **class**, **title**, **Z-order**, **WS_EX_* **, **click-through** overlays.
- **Input hooks** — `SetWindowsHookEx`, `Raw Input`, re-implemented `GetAsyncKeyState` chains.
- **Graphics pipeline** — DXGI / D3D vtables, `Present` hot patches, **swap chain** lifetime.
- **Script engines / RWX JIT** in the game process (some titles flag unusual stacks).

**Network**

- **Client → Epic/EAC** over **TLS** (often **pinning**): **not** a place you read plaintext from the `.sys` alone.
- **In-game** desync, impossible shots, **statistical** anomalies — **server** AC (separate from client EAC, but can share ban pipeline).

### II.2 “External” vs “internal” — expanded — **TYP**

| Concern | Internal (code in game) | External (separate process) |
|---------|------------------------|-----------------------------|
| **Visible in game address space** | **Yes** — full memory scan, hook detection | **No** (unless you inject) |
| **Image load** flags new DLLs | **Yes** (your cheat DLL) | **No** in-game, **yes** in **your** process if you have a file on disk |
| **OpenProcess / handles** to game | Same process **no** `OpenProcess` to self for cheat | **Service/kernel** can log **outbound** `OpenProcess` to the game from **suspicious** peers |
| **Overlays** | In-game = often **same** swap chain; separate overlay = new window (enumerated) | External overlay = **separate** process + window; still visible to **um** scans |
| **Driver used for read** (DMA / kernel read) | May avoid **usermode** RPM | **Mapper + driver** still visible in **module** / **object** model; **DMA** is a different (hardware) trust story |

*Neither model is “undetectable in principle” — the **signals** differ.*

### II.3 User-mode service: behaviors not covered in the short table — **TYP**

- **Self-repair** — re-download or replace a **touched** EAC file; failure → hard error and report.
- **Service recovery** — restart after crash; **crash loops** in EAC = telemetry.
- **Driver load / unload** coordination with the game launcher.
- **IPC** to kernel: **IOCTLs**, **filter communication port**, or **named** channels — reverse by **xrefs to CreateFile/ DeviceIoControl** in the `.exe`, not the `.sys` strings.
- **Child process** spawn for **setup** or **update** wizards; **UAC** elevation moments.
- **Per-game** config pulled from **cloud** (encrypted); **Oodle** in driver → likely **shared** with um for **big** config blobs.
- **Screenshot / evidence** capture in **some** AC products after report — **EAC** public docs are vague; do not assume **yes** in your build without tracing.

### II.4 Server-side, delayed bans, and “I wasn’t doing anything” — **TYP**

- **Bans** can trigger **after** the session: reports are **batched**; **ML** and **reputation** run server-side.
- **False positives** are **rare** in public talk but **exist**; appeals go through the **publisher** / Epic support, not a public “rule dump.”
- **Device** bans use **fingerprint** sets from §4.8 / II.1; **reinstalling the game** does not reset them.

### II.5 Public, legitimate sources to read (no “secret” rules)

- **EAC (consumer):** [https://www.easy.ac/](https://www.easy.ac/) — high-level product description, support articles (e.g. service behavior, errors).
- **Epic / EOS — anti-cheat for developers:** [Using the Anti-Cheat Interfaces](https://dev.epicgames.com/docs/game-services/anti-cheat/using-anti-cheat) and related EOS **Trust and Safety** / **Anti-Cheat** docs — *integration* and **client module** lifecycle, not OS internals.
- **Microsoft — kernel reference:** [Kernel-Mode Windows Driver](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/) and callback docs (process, thread, image, object, filter manager) — use to map **TYP** bullets to real APIs.
- **PCGamingWiki** or similar: **per-game** notes on *whether* a title uses EAC/BattlEye and **common** issues (not a detection list).

*These explain **expected** client behavior, not a detection encyclopedia — **by design**.*

### II.6 FAQ-style framework (“does it detect X?”) — **TYP** (how to think)

Answer each question in four buckets: **kernel**, **usermode service**, **in-game module**, **server**. Most “X” you care about will land in **1–2** buckets.

| Question pattern | How to reason |
|------------------|---------------|
| *Does it see tool Y by name?* | Maybe **if** a string/behavior exists; often **hashed** or **fuzzy** (window + cert + path). **Don’t** trust reddit one-liners. |
| *Will a VM work?* | **Hypervisor/VM** heuristics + **title policy** — check **per-game** and **EAC** error codes on boot. |
| *Will a kernel driver I wrote be hidden?* | **No** in general — see **object** and **load** order visibility; some **mappers** leave **forensic** traces. |
| *Is ReadProcessMemory enough to flag?* | The **open handle** and **call pattern** to the game, not a single `RPM` in isolation, drive risk — **TYP** aggregated signals. |

### II.7 Checklist: “I want the doc to be huge next time”

Do **all** of the following in your lab, then **merge** findings into a **private** annex (not necessarily this repo):

1. `strings -n 8` (or VT) on `EasyAntiCheat_EOS.exe` and every `*.dll` in that folder.  
2. IDA **import / export** table for those binaries — first screen already beats the `.sys`.  
3. **One** x64dbg session on the **service** with breakpoints on `WinHttpSendRequest` / `connect` to **label** the traffic shape (not to bypass production games you don’t own).  
4. **ETW** capture during **one** clean launch and **one** “interesting” test (still **your** app / **offline** if possible).  
5. **Diff** two EAC **versions** after a patch.  

That is how the **knowledge** grows — not by re-running strings on a packed kernel image alone.

<a id="ii8"></a>

### II.8 `EasyAntiCheat_EOS.exe` — (IDA) **OBS** — *this build*

*Captured while `EasyAntiCheat_EOS.exe` was the **active** IDA database (MCP `get_metadata`). The `.sys` was closed. Hashes/addresses apply only to this file on disk; updates will differ.*

#### II.8.1 Image identity

| Field | Value |
|------|--------|
| **Path (IDA metadata)** | `C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe` |
| **PE image base** | `0x400000` |
| **Image size (mapped)** | `0x103000` |
| **File size** | `0xFFF28` |
| **MD5** | `b46d788322465fde8dc2ff28c36eb2b0` |
| **SHA256** | `4dd387928fc2ccb7efde696cb3024afb38c1831420e4339408f62d8df2656bdd` |
| **Entry (CRT)** | `start` at `0x4852b0` |

#### II.8.2 Windows service (strings)

- **OBS:** `Easy Anti-Cheat Service (EOS)` — user-visible service name string.
- **OBS (embedded / shared help text):** the binary contains the full `EasyAntiCheat_EOS_Setup.exe` **CLI help** (install, uninstall, repair, `qa-factory-reset`, `verify-installation`, `verify-and-install`, `--version`, `--help`) including:
  - Default install root: `C:\Program Files (x86)\EasyAntiCheat_EOS`
  - **Cache** directory: `%AppData%\EasyAntiCheat`
  - **Args:** Epic Online Services **product identifier** (`productid`); **example** GUID in the help text: `95e760e6a6a447c28dc50db3e78d060f` (treat as format sample, not a secret).
- **OBS:** `EasyAntiCheat_EOS_Setup.pdb` (debug string path) — build artifact reference.

#### II.8.3 Epic / EOS telemetry (HTTPS) — full URL templates

These are **plain in the image**; they post to Epic’s **DataRouter**-style **telemetry** API (not the full anti-cheat rules engine, but the **client’s reporting/telemetry channel**).

| # | String (abridged only where repetitive) | Role |
|---|------------------------------------------|------|
| 1 | `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=sdkevents&AppID=EOSSDK.AntiCheatExt.Service&SessionId=` | **SDK events** path; `AppID` identifies **`EOSSDK.AntiCheatExt.Service`**. |
| 2 | `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=eteventstream&AppID=easyanticheat&SessionId=` | **Event stream** path; `AppID=easyanticheat` **literal**; `eteventstream` + `et` prefix on host. |

**Query parameters (shared):** `AppVersion=1.0.0`, `AppEnvironment=Production`, **`SessionId=`** (value appended at runtime).  
**TYP:** TLS + pinning / cert validation still apply; payload body is not visible as plaintext in the static image.

#### II.8.4 JSON envelope (Event Analytics) — field names (strings)

- **OBS** fragments used to build a **telemetry JSON** line including:
  - `{"Events":[` … `{"EventName":"` … `"Source":"` … `"BuildTime":"` … `"ProductId":"` … `"SandboxId":"` … `"OSName":"` … `"OSVer":"` …
- **TYP:** `EventName` / `Source` are where **categorized** service events (errors, health, game integration) are tagged — cross-reference the **name fragments** in §II.8.6 for examples.

#### II.8.5 HTTP / proxy stack (strings + import behavior)

- **OBS:** `libcurl` user-facing error strings and cookie jar template (`# Netscape HTTP Cookie File`, `curl.haxx.se`) — the executable embeds or statically links **libcurl**-style HTTP client code paths (HTTP/1.x–3, `CONNECT` proxy, SOCKS4/5 to proxy, NTLM, chunking, etc.).
- **OBS:** `winhttp.dll` with resolved names including `WinHttpOpen`, `WinHttpGetProxyForUrl`, `WinHttpGetIEProxyConfigForCurrentUser` (often **dynamically** used for **IE/system proxy** discovery before **curl** dials the real request).
- **OBS:** `Failed sending HTTP POST request` / `Failed sending HTTP request` (service-side client errors).
- **TYP:** `http_proxy` / proxy-related strings support corporate proxy and env-based config.

**User-Agent / product tokens (strings)**

- `Service/1.5.6` — service **component version** token.  
- `EOS/1.0.0` with `User-Agent` / `Content-Type` — EOS HTTP client fingerprint.

#### II.8.6 Telemetry / error **EventName** fragments (not an exhaustive “ban list”)

These appear as **C++ / analytics string literals**; they reflect **event taxonomy** the client can emit to Epic (health, game integration, **AntiCheat** error category, **system** errors). *They are not a 1:1 “detection = ban” list.*

- **OBS (examples):** `GameTrust`, `GameApplication`, `g.ChunkFailure`, `nAbnormal`, `GameHardError`, `AntiCheat.Error`, `g.BadOSVersion`, `ValidateError`, `riverInitTime` (as substring), `GameException`, `andboxInfo` / `andboxProcess` (likely `SandboxInfo` / `SandboxProcess` split), `Bugcheck`, `c.TestValue` (test hook).
- **TYP:** pair these with `EventName` in §II.8.4 and xrefs in IDA to see **which code paths** fire them (setup vs runtime vs game handshake).

#### II.8.7 Certificates, CNG, TPM (imports)

- **CRYPT32:** `Cert*`, `CryptQueryObject`, chain engine — **X.509** validation, **SCT** (OID strings include **`2.5.29.17`**, `2.5.4.3` in the binary for ASN.1 / display code paths).  
- **ncrypt / NCrypt*:** `NCryptOpenStorageProvider`, `NCryptImportKey`, `NCryptExportKey`, `NCryptFreeObject` — key material in **CNG** / platform crypto.  
- **tbs (TPM):** `Tbsi_Context_Create`, `Tbsi_GetDeviceInfo`, `Tbsip_Submit_Command`, etc. — **TPM** / **TBS** communication path in usermode (device trust / attestation **surface**, exact policy is server+title).  
- **CryptoAPI (legacy):** `CryptAcquireContextW`, `CryptCreateHash`, `CryptHashData`, `CryptGenRandom` — hashing / RNG for integrity or protocol.

#### II.8.8 SCM, process scan, file version, events

- **ADVAPI32:** `CreateServiceW`, `StartServiceW`, `OpenServiceW`, `ControlService`, `DeleteService`, `QueryService*`, `SetService*`, `RegisterServiceCtrlHandlerExW`, `StartServiceCtrlDispatcherW` — this binary **is** a **Windows service** host / installer surface. **Registry:** `Reg*` wide APIs. **Security descriptors / ACLs** for service hardening.  
- **KERNEL32 / PSAPI (K32*):** `K32EnumProcesses`, `K32GetModuleFileNameExW`, `K32GetProcessImageFileNameW`, `OpenProcess`, `IsDebuggerPresent` — **usermode** process/module enumeration and **debug presence** read.  
- **VERSION.DLL:** `GetFileVersionInfo*`, `VerQueryValueW` — PE version resource reads (file identity).  
- **wevtapi (optional / delay):** strings name `EvtQuery`, `EvtRender`, `EvtClose` — **Windows Event Log** query path (often for diagnostics or driver/service failure correlation).  
- **SHELL32:** `SHGetFolderPathW`, `SHGetKnownFolderPath`, `ShellExecuteExW`, `SHFileOperationW` — install paths, shell launch, file ops.

#### II.8.9 Other notable strings (OBS)

- `Copyright(C) Epic Games, Inc.`
- C++ / STL: `CoInitializeEx`, `invalid map<K, T> key`, `setup_error.error_registry`, `GetFinalPathNameByHandleW`
- **C++ RTTI / symbol soup** referencing **`Analytics`**, `LogEventsAsync`, `cBackgroundWorker`, namespace **`easyanticheat`**, `EventDescriptor` (confirms **structured** async event logging).
- `UTF-8` / `UTF-16LEUNICODE` — string conversion for HTTP / JSON.
- `Access to registry denied` — permission error path.

#### II.8.10 Imports summary by DLL (this PE)

*Full list is in the IDB; grouped here for skimming.*

| Module | **Representative** capabilities |
|--------|---------------------------------|
| **KERNEL32** | Files, `CreateFileMappingW` + `MapViewOfFile`, threads, `VirtualProtect`, `IsDebuggerPresent`, `VerifyVersionInfoW`, **K32** process APIs, `QueryPerformance*`, `GetTickCount` |
| **ADVAPI32** | Service + registry + `Crypt*` (legacy) + security descriptors + token (`OpenProcessToken`, `GetTokenInformation`) |
| **WS2_32** | `socket`, `connect`, `send`/`recv`, `getaddrinfo`, `WSA*` — raw TCP for stack or side paths |
| **CRYPT32** | Full **certificate** chain and store APIs |
| **ncrypt** | **CNG** key import/export |
| **tbs** | **TPM** |
| **VERSION** | File **version** resources |
| **SHELL32** | Known folders, shell execute, file op |
| **ole32** | `CoTaskMemFree` (COM alloc interop) |

*No separate **WinINet** import table in the captured list; **libcurl** + **WinHttp** (dynamic) cover HTTPS.*

---

## 11. Glossary (short)

| Term | Meaning |
|------|--------|
| **EOS** | Epic Online Services — platform & auth layer used with many EAC+Epic titles |
| **Flt** | File-system filter stack (minifilter) |
| **Ob** | Object Manager — handles to processes, threads, etc. |
| **VAD** | Virtual Address Descriptor — describes memory regions in a process |
| **DSE** | Driver Signature Enforcement |
| **BYOVD** | Bring your own vulnerable driver (signed, exploitable) — common **global** target for *security* and *cheat* discussions alike |

---

## 12. Revision / provenance

| Item | Note |
|------|------|
| **`EasyAntiCheat_EOS.sys`** `OBS` hashes, strings | IDA **MCP** when the **driver** was the active IDB |
| **`EasyAntiCheat_EOS.exe`** `OBS` hashes, strings, **§II.8** | IDA **MCP** when the **usermode service** was the active IDB (see **Part II.8** for full `OBS` dump) |
| **TYP** sections | Synthesized from public docs + standard Windows/AC architecture; not every bullet is provable for every EAC build without cross-version diff |

*When Epic/EAC update the product, re-run **hashing** and **string** extraction; treat game-specific behavior as a separate config layer on top of this core.*

---

## Appendix A — Plaintext and semi-plaintext strings / globals (this `EasyAntiCheat_EOS.sys`) — **OBS**

*Fragmented `a_` / `aX_` single-character globals are build-time split strings; list below focuses on **recoverable** names and paths.*

| Kind | Examples / content |
|------|---------------------|
| **Oodle build paths** | `...\eac\Client\Common\3rd_party\OodleDataCompression\src\core\newlz.cpp`, `oodlelzcompressors.cpp`, `oodlemalloc.cpp`, `newlzhc.cpp` |
| **Oodle symbols** | `oo2::OodleLZ_Decompress`, `oo2::Oodle_Core_Malloc_Failed` |
| **Oodle assert** | `threadPhase == OodleLZ_Decode_ThreadPhase1 \|\| threadPhase == OodleLZ_Decode_ThreadPhase2` |
| **Oodle Family / label strings (globals)** | `Kraken`, `Leviathan`, `Mermaid`, `Selkie`, `Hydra`, `Bitknit`, `Lamsub` / `Sub`, `Lzh` / `Lzhlw` / `Lznib` / `Lza` / `Lzna` / `Lzb16`, `Lzblw`, `Raw`, `Fast`, `Normal`, `Veryfast`, `Superfast`, `Identity`, `Default`, `False`, `None`, `TooHigh`, `BadChunkType`, `Aggressive`, `Disable`, `o1` |
| **Oodle / NewLZ decode paths** | `aOo2NewlzDecode`, `aOo2NewlzhcDeco` (and related chunk type names `aNewlzChunkType`, `aNewlzfChunkTyp`, `aNewlzhcChunkTy`, `aMultiarraySDD`) |
| **Hyper** | Section names `HyperFast1`..`4`; string labels `Hyperfast1`..`Hyperfast4` and `Optimal1`..`Optimal5` (Oodle “hyperfast / optimal” compression levels) |
| **PE / loader** | `FLTMGR.SYS`, `__imp_FltRegisterFilter`, `__IMPORT_DESCRIPTOR_FLTMGR.SYS` |
| **UTF-16 path** | `EasyAntiCheat_EOS\` |
| **Product / event** | `Spec ID Event03` |
| **Query key** | `gameid=` |
| **File extension fragments** | `.ocx` (and related), `.sys` / extension atoms (`aSys`, `aDll`) |
| **Wintrust / cert store (fragments; full API names are assembled in code)** | `WintrustCertificateTrust`, `softpubCheckCert`, `softpub` family, `AuthRoot`, `FlightRoot`, `rustedAppRoot`, `s\SOFTWARE\Microsoft\SystemCertificates\%s\Certificates\` |
| **CFG (compiler)** | `__guard_check_icall_fptr`, `__guard_dispatch_icall_fptr`, `__guard_xfg_check_icall_fptr`, `__guard_xfg_dispatch_icall_fptr`, `__guard_xfg_table_dispatch_icall_fptr`, `__castguard_check_failure_os_handled_fptr` |
| **Security** | `__security_cookie` |
| **Exception metadata** | `ExceptionDir` (PE exception directory) |
| **Misc. packed blobs** | High-address labels like `a3z3`, `a94u4` (opaque / packed data markers in IDA) |

**Note:** the driver also contains **kilobytes** of **short garbage-like strings** (5–6 bytes) that are **code or decryption sleds**, not meaningful API names. Ignore them in string searches unless you are **scripting** unpack.

---

## Appendix B — `EasyAntiCheat_EOS.exe` (this build) — **OBS** at a glance

| Category | What we saw in IDA (see **§II.8** for detail) |
|----------|-----------------------------------------------|
| **Identity** | `b46d7883…` MD5, `4dd38792…` SHA256, base `0x400000`, `start` @ `0x4852B0` |
| **Service** | String `Easy Anti-Cheat Service (EOS)`; full **Setup** CLI help + `%AppData%\EasyAntiCheat` cache path |
| **Telemetry URLs** | `api.epicgames.dev/.../datarouter/...&AppID=EOSSDK.AntiCheatExt.Service&…` and `datarouter.ol.epicgames.com/...&AppID=easyanticheat&…` |
| **JSON keys** | `Events`, `EventName`, `Source`, `BuildTime`, `ProductId`, `SandboxId`, `OSName`, `OSVer` |
| **HTTP** | **libcurl**-family strings; **WinHttp** for proxy; `Service/1.5.6`, `EOS/1.0.0` |
| **Crypto / HW** | **CRYPT32** + **CNG (NCrypt)** + **TPM (TBS)** + legacy **Crypt** hash/RNG |
| **SCM** | Create/start/query/set service — Windows **service** binary |
| **UM recon** | `K32EnumProcesses`, `K32GetModuleFileNameExW`, `OpenProcess`, `IsDebuggerPresent` |
| **Event log** | `EvtQuery` / `EvtRender` string refs |
| **RTTI** | `Analytics` / `LogEventsAsync` / `easyanticheat` / `EventDescriptor` |

*Appendix B is a one-page index; **Part II.8** is the full write-up.*

---

*End of document.*
