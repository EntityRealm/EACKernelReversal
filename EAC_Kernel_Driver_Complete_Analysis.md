# Easy Anti-Cheat (EAC) Kernel Driver — Complete Technical Analysis

> Comprehensive reverse engineering documentation covering cryptography, detection methods, vulnerabilities, and architectural analysis of the EAC kernel driver (`EasyAntiCheat.sys`).
> 
> **Base Address:** `0xFFFFF807C1E10000` (analyzed build)  
> **Binary Size:** ~8 MB (Code: ~7 MB, Data: ~1 MB)

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Cryptography & Obfuscation](#2-cryptography--obfuscation)
3. [Detection Methods](#3-detection-methods)
4. [External Cheat Detection](#4-external-cheat-detection)
5. [Internal Cheat Detection](#5-internal-cheat--injection-detection)
6. [IOCTL & Driver Communication](#6-ioctl--driver-communication)
7. [Hardware ID & Spoofer Detection](#7-hardware-id--spoofer-detection)
8. [Telemetry System](#8-telemetry-system)
9. [User-Mode Component (Ring 3)](#9-user-mode-component-ring-3)
10. [User-Mode Techniques & Gaps](#10-user-mode-techniques--gaps)
11. [Vulnerabilities & Detection Gaps](#11-vulnerabilities--detection-gaps)
12. [Function Reference](#12-function-reference)
13. [Global Data Structures](#13-global-data-structures)

---

## 1. Architecture Overview

### 1.1 Ring 0 vs Ring 3 Architecture

```
User Mode (Ring 3)                    Kernel Mode (Ring 0)
─────────────────────────────────    ─────────────────────────────────
Game.exe (Protected Process)                EasyAntiCheat.sys
    │                                         │
    ├── GameModule.dll (EAC SDK)              ├── DriverEntry
    │       │                                 ├── IOCTL Dispatch
    │       └── DeviceIoControl               ├── Process/Thread Callbacks
    │               │                         ├── VAD Tree Scanner
    │               ▼                         ├── Handle Table Walker
EasyAntiCheat.exe (Service)                 ├── Cryptographic Engine
    │                                         │   (P-256, Zstd, SHA)
    ├── Window/Overlay Detection              ├── Hardware ID Collection
    ├── Anti-Debug Checks                     └── Telemetry Assembler
    └── Network Client (HTTPS)
            │
            ▼
    EAC Backend Servers
    (*.easyanticheat.net)
```

### 1.2 Key Design Principles

- **No Import Table**: All Windows API calls resolved via encrypted function pointer table
- **String Obfuscation**: No plaintext strings; runtime XOR decoding
- **Signed Telemetry**: All reports cryptographically signed with P-256 ECDSA
- **Kernel-First**: Critical detection logic runs at Ring 0; user-mode is secondary
- **Multi-Source Validation**: Hardware IDs cross-checked across 6+ independent sources

---

## 2. Cryptography & Obfuscation

### 2.1 P-256 Elliptic Curve Cryptography

EAC implements a full **secp256r1 / NIST P-256** stack for:
- Telemetry packet signing
- Challenge-response authentication with backend
- Code integrity verification

#### Layer 1: Field Arithmetic (9-Limb 30-Bit Radix)

**Function**: `sub_FFFFF807C1E21280` (size: 0x409)

256-bit field elements stored as 9 × 30-bit limbs to prevent 64-bit overflow:

```c
// P-256 field element representation
typedef struct {
    uint32_t limbs[9];  // 9 × 30-bit = 270 bits (top 14 bits unused)
} P256_FieldElement;

// Prime: p = 2^256 - 2^224 + 2^192 + 2^96 - 1

// Polynomial multiplication with carry propagation
void P256_FieldMul(uint32_t* result, uint32_t* a, uint32_t* b) {
    uint64_t temp[18] = {0};
    
    // Schoolbook multiply (9×9 = 81 partial products)
    for (int i = 0; i < 9; i++) {
        for (int j = 0; j < 9; j++) {
            temp[i + j] += (uint64_t)a[i] * b[j];
        }
    }
    
    // Carry propagation with 30-bit masking
    uint64_t carry = 0;
    for (int i = 0; i < 17; i++) {
        uint64_t sum = temp[i] + carry;
        result[i] = sum & 0x3FFFFFFF;  // Keep bottom 30 bits
        carry = sum >> 30;              // Propagate top bits
    }
    result[17] = carry;
}
```

#### Layer 2: Constant-Time Scalar Multiplication

**Function**: `sub_FFFFF807C1E226E0` (Montgomery Ladder, size: 0x31D)

Implements **2-bit NAF (Non-Adjacent Form)** window method:
- Processes 2 bits per iteration (128 rounds for 256-bit scalar)
- Constant-time conditional swap prevents timing side-channels:

```c
// Constant-time conditional swap (no branches)
void ConditionalSwap(uint8_t* a, uint8_t* b, int condition) {
    uint8_t mask = -(condition);  // 0xFF if true, 0x00 if false
    for (int i = 0; i < 32; i++) {
        uint8_t diff = (a[i] ^ b[i]) & mask;
        a[i] ^= diff;
        b[i] ^= diff;
    }
}
```

#### Layer 3: Modular Reduction

**Function**: `sub_FFFFF807C1E1AF00` (Montgomery/Barrett, size: 0x5EB)

```c
// 62-bit Montgomery reduction
uint64_t montgomery_reduce(uint128_t product, uint64_t modulus, uint64_t r_inv) {
    uint64_t q = (uint64_t)(product * r_inv) & 0x3FFFFFFFFFFFFFFF;
    uint128_t t = product + (uint128_t)q * modulus;
    uint64_t result = (uint64_t)(t >> 62);
    return (result >= modulus) ? result - modulus : result;
}
```

### 2.2 Number Theoretic Transform (NTT)

**Function**: `sub_FFFFF807C1E1AF00` (shared with Montgomery)

- Uses 62-bit prime field (`& 0x3FFFFFFFFFFFFFFF`)
- FFT over modular arithmetic for polynomial multiplication
- Applications: Lattice-based crypto, zero-knowledge proofs, RSA acceleration

**Key Operations**:
- Butterfly: `sub_FFFFF807C1E1AB00` (Cooley-Tukey)
- Bit-reversal permutation: `sub_FFFFF807C1E1AA80`
- Finalize (divide by n): `sub_FFFFF807C1E1A7C0`

### 2.3 Zstd Compression Engine

Complete Zstandard implementation with three performance tiers:

| Tier | Function | Size | Features |
|------|----------|------|----------|
| SSE2 | `sub_FFFFF807C1E11EE0` | 0x579 | 2-stream Huffman, 128-bit XMM |
| AVX2 v1 | `sub_FFFFF807C1E12460` | 0x54D | 256-bit YMM, 2 independent streams |
| AVX2 v2 | `sub_FFFFF807C1E13100` | 0x577 | 6 parallel streams, 15 bytes/iteration |

**Key AVX2 Instructions Used**:
- `vpinsrb` — Insert byte into XMM
- `vmovdqu` — Unaligned 256-bit move
- `vpaddq` — Parallel 64-bit add

**Supporting Functions**:
- Frequency table builder: `sub_FFFFF807C1E11C00` (entropy estimator)
- Min-heap: `sub_FFFFF807C1E30B00` (24-byte nodes)
- Quicksort: `sub_FFFFF807C1E30C20` (introsort, median-of-3)

### 2.4 Hash Algorithm Suite

**Function**: `sub_FFFFF807C1E3A4C0` (Selector-based initialization)

| Selector | Algorithm | Output | Initialization Constants |
|----------|-----------|--------|-------------------------|
| 1 | SHA-1 | 20 bytes | `0x67452301`, `0xEFCDAB89`, `0x98BADCFE`, `0x10325476`, `0xC3D2E1F0` |
| 2 | MD5 | 16 bytes | `1732584193`, `-271733879`, `-1732584194`, `271733878` |
| 4 | SHA-224 | 28 bytes | `0xC1059ED8`, `0x367CD507`, `0x3070DD17`, `0xF70E5939`... |
| 5 | SHA-256 | 32 bytes | `0x6A09E667`, `0xBB67AE85`, `0x3C6EF372`, `0xA54FF53A`... |
| 6 | SHA-384 | 48 bytes | → `sub_FFFFF807C1E3BCCC` |
| 7 | SHA-512 | 64 bytes | → `sub_FFFFF807C1E3BB98` |

**Usage**:
- SHA-256: Module file integrity
- SHA-512: Telemetry authentication tags
- MD5: Fast process memory uniqueness checks
- SHA-1: Legacy game file verification

### 2.5 Encrypted Function Pointer Dispatch

EAC has **no import table**. All kernel API calls resolved via encrypted slots:

**Resolver**: `sub_FFFFF807C1ED4320`

```c
// Encrypted pointer table at 0xFFFFF807C2068E78
typedef struct {
    uint64_t encrypted_ptr;
    uint64_t constant_a;
    uint64_t constant_b;
} EncryptedFnSlot;

// Decryption formula:
// fn_ptr = (slot->encrypted_ptr * constant_a) ^ constant_b

// Example slots:
// Slot 0: PsGetCurrentProcess equivalent
//   A: 0x936ACF702E4281A9, B: 0xFA85638DCFA646E7
// Slot 1: Packet serializer  
//   A: 0xE615DAFE9811D559, B: 0x00A559FABE750D69
// Slot 2: PsGetProcessSessionId
//   A: 0xF3EC14C2131FEE4F, B: 0xBE0DAFCD89B39CD1
// Slot 3: KeQuerySystemTime
//   A: 0xE462A05B3E35A30F, B: 0x7D67C96867B51F90
```

**Key Table Layout**:
```
0xFFFFF807C2068E78  → Slot 0: PsGetCurrentProcess
0xFFFFF807C2068E88  → Slot 1: Packet serializer
0xFFFFF807C2068EC8  → Slot 2: PsGetProcessSessionId
0xFFFFF807C2068EE8  → Slot 3: KeQuerySystemTime
... +0x10 increments ...
```

### 2.6 String Obfuscation

- No plaintext strings in binary
- Globals named `a41`, `a42`, ... `a7e` in IDA
- Rolling XOR cipher with position-dependent key
- API names only appear in RAM during execution

### 2.7 SIMD-Based Algorithm Obfuscation

Hand-written AVX2/SSE2 assembly confuses decompilers:
- 40+ XMM/YMM variables in single functions
- Mixed SIMD and scalar paths
- Deliberate type inference breaking

**Example** (from `sub_FFFFF807C1E13100`):
```c
// Hex-Rays struggles with:
__m256i v0 = _mm256_loadu_si256((__m256i*)src);
__m128i v1 = _mm_insert_epi8(v0, byte_val, 0);
// ... complex shuffling ...
```

### 2.8 Driver Unload Canary

**Function**: `sub_FFFFF807C1E50D40`

```c
// Canary check before cleanup
const uint64_t CANARY = 0xBC44A31CA74B4AAFuLL;
if (*(uint64_t*)g_pStateBlock == CANARY && g_pStateBlock) {
    ObjectCleanup(g_pStateBlock);
    FreePoolWrapper(v1);
}
g_pStateBlock = 0;
```

---

## 3. Detection Methods

### 3.1 Process Scanning via EPROCESS

EAC reads `EPROCESS` offsets directly (bypassing user-mode hooks):

| Field | Offset | Purpose |
|-------|--------|---------|
| UniqueProcessId | +56 | Token/PID verification |
| InheritedFromUniqueProcessId | +64 | Parent chain analysis |
| ImageFileName | +96 | 15-char name hash |
| Peb/VadRoot | +240 | Memory map traversal |
| ObjectTable | +376 | Handle table access |
| Protection flags | +556 | PS_PROTECTION validation |

**Function**: `sub_FFFFF807C1E1DD80` (Telemetry assembler)

### 3.2 VAD Tree Inspection

**Virtual Address Descriptor** tree at `EPROCESS+240` — tracks every mapped memory region.

**Targets**:
1. **Manually Mapped PE Headers**: Private memory + executable + no file backing
2. **RWX Memory**: `PAGE_EXECUTE_READWRITE` (0x40) — immediate red flag
3. **Suspicious Sizes**: Tiny executable regions (<4KB) outside module boundaries

**VAD Node Structure**:
```c
// EAC reads at offsets: 60, 64, 52, 461, 41 bytes
// Corresponding to MMVAD_SHORT, UNICODE_STRING paths, binary fingerprints

typedef struct _MMVAD {
    ULONG_PTR StartingVpn;      // >> PAGE_SHIFT for address
    ULONG_PTR EndingVpn;
    union {
        struct {
            ULONG Protection : 5;  // PAGE_EXECUTE_* etc.
            ULONG VadType : 3;     // 0=Private, 1=Mapped, 2=Image
        } VadFlags;
    } u;
    PVOID SubSection;           // File backing (NULL = private)
} MMVAD;
```

**Suspicious Indicators**:
- `VadType == 0` (Private) + `Protection & PAGE_EXECUTE` + `SubSection == NULL`
- `Protection == PAGE_EXECUTE_READWRITE` (0x40)
- Image type but not in PEB module list

### 3.3 Handle Table Walking

EAC walks kernel handle tables directly (not `NtQuerySystemInformation`):

**Suspicious Access Masks**:
| Mask | Value | Trigger |
|------|-------|---------|
| PROCESS_VM_READ | 0x0010 | 🔴 Immediate flag |
| PROCESS_VM_WRITE | 0x0020 | 🔴 Immediate flag |
| PROCESS_VM_OPERATION | 0x0008 | 🔴 Immediate flag |
| PROCESS_ALL_ACCESS | 0x1FFFFF | 🔴 Immediate flag |
| PROCESS_QUERY_INFORMATION | 0x0400 | 🟠 Flag + watchlist |

**Method**: Read `_EPROCESS.ObjectTable` → Walk `HANDLE_TABLE` tree (L1→L2→L3) → Decode `HANDLE_TABLE_ENTRY`:
```c
OBJECT_HEADER* header = (OBJECT_HEADER*)(entry.ObjectPointerBits << 4);
DWORD access = entry.GrantedAccessBits << 2;
```

### 3.4 Thread Monitoring

**Callback**: `PsSetCreateThreadNotifyRoutine`

**Detects**:
- Remote thread injection (`CreateRemoteThread`)
- Thread hijacking (suspicious `RIP` register values)
- Start addresses outside known modules

**Detection Logic**:
```c
VOID ThreadNotifyCallback(HANDLE pid, HANDLE tid, BOOLEAN create) {
    if (!create || pid != gamePID) return;
    
    PVOID startAddr = PsGetThreadStartAddress(thread);
    
    // Check if start address is inside known module
    if (!IsInKnownModule(startAddr)) {
        flag_suspicious_thread(tid, startAddr);
    }
    
    // Classic LoadLibrary injection signature
    if (startAddr == cached_LoadLibraryA || 
        startAddr == cached_LoadLibraryW) {
        flag_loadlibrary_injection(pid, tid);
    }
}
```

### 3.5 Kernel Module Enumeration

**Primary**: Walk `PsLoadedModuleList` (doubly-linked list of `LDR_DATA_TABLE_ENTRY`)

**Per-Module Checks**:
- Digital signature (Authenticode)
- Path on disk (temp folders = suspicious)
- Module name hash (blacklist comparison)
- Dispatch routine pointers (hook detection)

**DKOM Counter-Measure**:
- Scan physical memory pages for `MZ`/`PE` headers
- Compare discovered PE images against `PsLoadedModuleList`
- Unlisted PE images = hidden driver

### 3.6 Kernel Integrity Checks

**SSDT Hook Detection**:
- Read `KeServiceDescriptorTable`
- Verify entries point into `ntoskrnl.exe` code section
- External pointers = hooked

**Inline Hook Detection**:
- SIMD hash routines compute checksums over kernel function prologues
- Frequency histogram analysis (entropy detection)

**Driver Dispatch Hook Detection**:
```c
// Check MajorFunction[] pointers
for (int i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; i++) {
    PVOID handler = driver->MajorFunction[i];
    if (handler < driver->DriverStart || 
        handler >= driver->DriverStart + driver->DriverSize) {
        report_hook(driver, i, handler);
    }
}
```

### 3.7 Timing & Anti-VM Detection

**KUSER_SHARED_DATA** (`0xFFFFF78000000014` kernel, `0x7FFE0000` user):
```c
// TickCountLow updated every ~15ms
ULONG tick = *(ULONG*)0xFFFFF78000000014;
```

**VM Detection Signals**:
| Signal | Detection Method |
|--------|------------------|
| CPUID hypervisor bit | Leaf 0x40000000 |
| Near-zero uptime | TickCountLow < 60s |
| Suspicious disk model | "VBOX HARDDISK", "VMware" |
| SMBIOS manufacturer | "VMware", "VirtualBox", "QEMU" |
| MAC OUI prefix | 00:0C:29 (VMware), 08:00:27 (VirtualBox) |
| PCI device IDs | VMware SVGA (0x0405), VBox GA (0xBEEF) |

---

## 4. External Cheat Detection

### 4.1 Handle-Based Detection (Primary Vector)

External cheats must open handles to the game process. EAC enumerates all handles system-wide.

**Legitimate Exceptions** (Whitelist):
- `WerFault.exe` (Windows Error Reporting)
- Antivirus products (path hash matched)
- NVIDIA overlay (`nvcontainer.exe`)
- Steam overlay (`GameOverlayRenderer64.dll`)

**Detection Flow**:
```c
// For every process P:
//   For every handle H in P's handle table:
//     If H.ObjectType == Process && H.Object == GameEPROCESS:
//        Check H.GrantedAccess

if ((access & (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_ALL_ACCESS)) 
    && ownerProcess != gameProcess) {
    flag_external_cheat(ownerProcess);
}
```

### 4.2 MiLookupSystemHandle

EAC accesses kernel handle table structure directly:
```c
// HANDLE_TABLE structure via EPROCESS.ObjectTable
// TableCode indicates 1/2/3 level table
// Each HANDLE_TABLE_ENTRY contains:
//   - ObjectPointerBits (59-bit encoded)
//   - GrantedAccessBits (25-bit mask)
```

### 4.3 Cross-Process Memory Access Patterns

**Process Creation Callback** (`PsSetCreateProcessNotifyRoutine`):
- Checks process name against blacklist
- Validates parent process (spawning by cheat launcher = flag)
- Monitors if process opens game handle

### 4.4 Window & UI Overlay Detection

**User-Mode Checks** (EAC.exe):
```c
// Suspicious window styles:
#define OVERLAY_STYLE (WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED)

// DWM composition abuse:
DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, &rect, sizeof(rect));
// Check for windows positioned exactly over game rect
```

**Detection**:
- `EnumWindows` + `GetWindowLongPtr` for style analysis
- `WS_EX_TOOLWINDOW` (hides from Alt+Tab) = suspicious

### 4.5 Known External Cheat Driver Signatures

Blacklist at `aBin` / `aBin_0` (`0xFFFFF807C1FFEE10`, `0xFFFFF807C1FFEDF0`):

| Driver Type | Bypass Method | Detection |
|-------------|---------------|-----------|
| Physical memory mapper | `\Device\PhysicalMemory` direct read | Module name hash |
| MmCopyMemory wrapper | Kernel `MmCopyMemory` via vulnerable driver | Dispatch hook |
| CR3 mapper | Read target CR3, map pages directly | CPUID/MSR patterns |
| SSDT patcher | Patches `NtReadVirtualMemory` | SSDT hash check |

---

## 5. Internal Cheat & Injection Detection

### 5.1 LoadLibrary Injection Detection

**Vector 1**: Thread creation callback catches `LoadLibraryA`/`W` as start address.

**Vector 2**: Handle inspection catches `PROCESS_CREATE_THREAD | PROCESS_VM_WRITE`.

**Vector 3**: Post-load PEB module list scan checks:
- Is module on disk?
- Is it signed?
- Does `DiskHash == InMemoryHash`?

### 5.2 Manual Mapping Detection

**Manual Map Process**:
1. Allocate RWX memory in target
2. Copy PE headers + sections
3. Apply relocations manually
4. Resolve imports manually
5. Call `DllMain` directly
6. Erase PE headers (optional)

**Detection Methods**:

**VAD Tree Scan (Primary)**:
```c
// Walk VAD tree via EPROCESS+240
if (vad->u.VadFlags.VadType == 0 &&  // Private
    (vad->u.VadFlags.Protection & PAGE_EXECUTE) &&
    vad->SubSection == NULL) {         // No file backing
    flag_manual_map(vad->StartingVpn);
}
```

**PE Header Scan in Private Memory**:
- Section boundaries at page-aligned offsets
- Import table fingerprints (resolved function pointer arrays)
- `.text` section entropy patterns
- Export directory remnants

**RWX Region Flagging**:
- `PAGE_EXECUTE_READWRITE` (0x40) = immediate report
- Legitimate code is `RX` or `RW`, never both

### 5.3 APC Injection Detection

```c
// Check ETHREAD.ApcState.UserApcPending
// Check ETHREAD.ApcState.ApcListHead[UserMode]
// Look for APC pointing to LoadLibraryA or non-module address
```

**Weakness**: APC may execute before EAC checks, leaving empty queue.

### 5.4 Thread Hijacking Detection

**Technique**: Suspend thread, modify `RIP` register, resume.

**Detection**:
1. Periodic thread scan: Check `Rip` outside known modules
2. Exception/trap callbacks during context switches
3. Post-hijack artifact detection (memory allocations)

### 5.5 Process Hollowing / Doppelgänging

**Process Hollowing**: Launch legit process suspended, unmap code, replace with cheat, resume.

**Process Doppelgänging**: Use NTFS transactions to create phantom file, map it, roll back transaction.

**Detection**:
```c
// Compare EPROCESS.SectionObject.FileObject path 
// against EPROCESS.SeAuditProcessCreationInfo.ImageFileName
if (sectionPath != imagePath) {
    flag_process_hollowing();
}

// Doppelgänging: File-backed VAD with no valid MftFileRecord
if (vad->SubSection && !HasValidMftRecord(vad)) {
    flag_phantom_section();
}
```

### 5.6 Kernel-Mode DLL Injection Detection

**Technique**: Kernel driver allocates memory, copies DLL, fixes relocations, queues APC.

**Detection**:
- DKOM scan finds injector driver
- VAD tree still shows injected region
- PEB scan finds unlisted module

### 5.7 VAD Tree Deep Dive

**Structure Validation**:
```c
ForEachVADNode(gameProcess) {
    CheckProtection();      // RWX = critical
    CheckVadType();         // Private + Exec = suspicious
    CheckSubSection();      // NULL = no file backing
    CheckSize();            // >10MB private exec = flag
    CrossReferencePEB();    // VAD exists but not in PEB = hidden
}
```

**Why Hard to Beat**:
- Removing VAD node requires kernel privileges
- Kernel privileges → EAC driver scanner finds attacker's driver
- Circular dependency for attacker

### 5.8 PEB Module List Integrity

**Three Lists**:
- `InLoadOrderModuleList` (load time)
- `InMemoryOrderModuleList` (memory address)
- `InInitializationOrderModuleList` (init order)

**Cross-Validation**:
```c
// Walk PEB list, verify each entry has corresponding VAD node
// Walk VAD tree, verify each image node has PEB entry
if (PEBEntryExistsButNoVAD()) flag_peb_tampering();
if (VADImageExistsButNoPEB()) flag_hidden_module();
```

### 5.9 Code Cave & Shellcode Detection

**Method**: Compare on-disk vs in-memory hashes:
```c
// For each loaded module:
// 1. Load on-disk version from System32
// 2. Hash .text section, IAT, export table, entry point ±512 bytes
// 3. Compare with in-memory hash
// 4. Mismatch = modification (code cave, hook, patch)
```

**Code Cave Signature**:
```asm
; Legitimate padding:
ret
int3, int3, int3...

; Code cave injection:
ret
mov rax, cheatAddress  ; Injector placed this
jmp rax
```

---

## 6. IOCTL & Driver Communication

### 6.1 Device Object Architecture

```
User Mode: CreateFile("\\.\EasyAntiCheat") → HANDLE
                    ↓
Windows I/O Manager builds IRP
                    ↓
EAC Driver: MajorFunction[IRP_MJ_DEVICE_CONTROL]
                    ↓
Dispatch to sub-handler based on IoControlCode
```

**IOCTL Structure**:
```c
// Windows IOCTL encoding:
// Bits 31-16: DeviceType
// Bits 15-14: Access (read/write)
// Bits 13-2:  Function (0x800+ = vendor)
// Bits 1-0:   Method (00=buffered, 01=in direct, 10=out direct, 11=neither)

// EAC uses METHOD_BUFFERED for all transfers
```

### 6.2 Known IOCTL Categories

| Category | Direction | Purpose |
|----------|-----------|---------|
| INIT/HANDSHAKE | R3→R0 | Authentication, session key exchange |
| SCAN_REQUEST | R3→R0 | Request specific scan |
| SCAN_RESULT | R0→R3 | Return binary scan data |
| MODULE_LIST | R0→R3 | Loaded kernel modules |
| TELEMETRY_COLLECT | R3→R0 | Trigger assembly |
| TELEMETRY_FETCH | R0→R3 | Return compressed+encrypted blob |
| HEARTBEAT | R3→R0 | Keep-alive (~5s interval) |
| GAME_PID_SET | R3→R0 | Register protected game PID |

### 6.3 Encrypted Function Dispatch Details

**Resolution Formula**:
```c
typedef uint64_t (*DecryptedFn)();

DecryptedFn ResolveFunction(EncryptedSlot* slot) {
    uint64_t decrypted = (slot->encrypted_value * slot->constant_a) 
                        ^ slot->constant_b;
    return (DecryptedFn)decrypted;
}

// Example from sub_FFFFF807C1E1DD80:
uint64_t v3 = ResolveEncryptedPtr(&unk_FFFFF807C2068E78);
uint64_t result = ((uint64_t(*)(void))(
    (0x936ACF702E4281A9uLL * v3) ^ 0xFA85638DCFA646E7uLL
))();
```

### 6.4 Kernel Driver Enumeration

**Blacklist**: `aBin` (`0xFFFFF807C1FFEE10`), `aBin_0` (`0xFFFFF807C1FFEDF0`)

**Categories**:
- Kernel memory readers (mhyprotect, PhyMem)
- HWID spoofers
- Debug tools (WinDbg stubs)
- Hypervisors (VMware SVGA, VBox additions)
- Cheat frameworks
- Vulnerable signed drivers (Dell BIOSConnect, Ene.sys)

### 6.5 Dispatch Table Hook Detection

```c
// Check every loaded driver
PDRIVER_OBJECT driver = ...;
for (int i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; i++) {
    PVOID handler = driver->MajorFunction[i];
    if (handler < driver->DriverStart || 
        handler >= driver->DriverStart + driver->DriverSize) {
        // Hook detected: handler points outside driver
        log_hook(driver->DriverName, i, handler);
    }
}
```

### 6.6 Filter Driver Detection

Walk device stacks using:
- `IoGetAttachedDeviceReference`
- `IoGetLowerDeviceObject`

Check for:
- Unexpected layer counts
- Device type mismatches
- Unrecognized driver names in stack

### 6.7 Storage Driver IOCTL for HWID

Direct kernel-mode storage queries:
```c
// 1. Disk serial (raw ATA)
IOCTL_ATA_PASS_THROUGH → ATA IDENTIFY DEVICE (0xEC)
Serial at bytes [20..39] (20 ASCII chars)

// 2. Storage query property (high-level)
IOCTL_STORAGE_QUERY_PROPERTY → StorageDeviceProperty

// 3. Volume GUID
IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS

// 4. Permanent MAC (hardware-burned)
IOCTL_NDIS_QUERY_GLOBAL_STATS → OID_802_3_PERMANENT_ADDRESS
```

---

## 7. Hardware ID & Spoofer Detection

### 7.1 Hardware ID Sources (6 Independent Paths)

| Source | Method | Spoof Difficulty |
|--------|--------|------------------|
| ATA Drive Serial | `IOCTL_ATA_PASS_THROUGH` | Very Hard (firmware reflash) |
| Storage Query Property | `IOCTL_STORAGE_QUERY_PROPERTY` | Hard |
| Volume GUID | Registry + IOCTL | Medium (offline reg edit) |
| Permanent MAC | `OID_802_3_PERMANENT_ADDRESS` | Hard (EEPROM write) |
| GPU PnP Instance ID | `IoGetDeviceProperty` | Medium (registry) |
| SMBIOS Firmware | `SystemFirmwareTableInformation` | Very Hard (BIOS reflash) |

### 7.2 Cross-Source Comparison Logic

```c
composite_id = hash(
    ata_serial,
    storage_query_serial,
    volume_guid,
    permanent_mac_1,
    permanent_mac_2,
    gpu_instance_id,
    smbios_system_uuid,
    smbios_board_serial
);

// Any inconsistency between sources = spoofing detected
if (ata_serial != storage_query_serial) {
    flag_spoofing_attempt();
}
```

### 7.3 Spoofer Driver Detection

**Why Spoofers Need Drivers**:
- Must intercept kernel-mode IOCTLs
- Modern Windows requires WHQL cert (revoked if leaked)
- Alternative: BYOVD (Bring Your Own Vulnerable Driver)

**EAC Checks**:
1. DSE status (`g_CiOptions` != 0x6 = suspicious)
2. Signature verification on all drivers
3. Known-vulnerable driver list (ene.sys, dbutil_2_3.sys, etc.)

### 7.4 Storage Driver Hook Detection

```c
// Check disk.sys MajorFunction table
PDRIVER_OBJECT disk = get_driver_object(L"\\Driver\\Disk");
for (int i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; i++) {
    if (!is_in_module_range(disk->MajorFunction[i], 
                           disk->DriverStart, 
                           disk->DriverSize)) {
        report_storage_hook(i, disk->MajorFunction[i]);
    }
}
```

### 7.5 NDIS Spoofing Detection

```c
// Compare PERMANENT vs CURRENT MAC
// Check MiniportCharacteristics.OidRequestHandler
// Validate NDIS_MINIPORT_BLOCK handler table
```

### 7.6 GPU Spoofing Detection

```c
// 1. PnP Device Enumeration
IoGetDeviceProperty(..., DEVPKEY_Device_InstanceId, ...);

// 2. Check DxgKrnl dispatch tables
// 3. Cross-reference DXGI adapter LUID with kernel PnP data
```

### 7.7 SMBIOS Validation

```c
// Read via NtQuerySystemInformation(SystemFirmwareTableInformation, 'RSMB')
// Also read raw ACPI from physical memory via MmMapIoSpace
// Compare both readings

// Validated fields:
// - Type 1 (System): UUID, Serial (must be unique, non-zero)
// - Type 2 (Baseboard): Serial (check for "To be filled", "None", empty)
// - Type 3 (Chassis): Asset Tag (often overlooked by spoofers)
```

### 7.8 Timing Anomaly Detection

```c
t0 = KUSER_SHARED_DATA.TickCountLow;
result = query_disk_serial();
t1 = KUSER_SHARED_DATA.TickCountLow;
latency = t1 - t0;

// Expected: 1-10ms (hardware)
// Hook intercept: 50-500ms (additional processing)
// Cached/static: <0.1ms (too fast)
// All three scenarios flagged
```

### 7.9 VM Detection Matrix

| Signal | Suspicious Value |
|--------|------------------|
| System uptime | < 60 seconds |
| CPUID hypervisor bit | Bit 31 of ECX set |
| Hypervisor vendor | VMware, VirtualBox, QEMU |
| SMBIOS manufacturer | VMware, VBOX, QEMU, Microsoft Corporation |
| Disk model | VBOX HARDDISK, VMware, QEMU HARDDISK |
| MAC OUI | 00:0C:29 (VMware), 08:00:27 (VirtualBox) |
| PCI IDs | VMware SVGA II (0x0405), VirtualBox GA (0xBEEF) |

### 7.10 Hardware Ban Process

1. Composite HWID hash transmitted in signed telemetry
2. Server stores hash against banned account
3. On next launch, recalculate hash
4. Match = ban applied (account-independent)

**Robustness**: Changing one source feasible; changing all simultaneously without inconsistency detection extremely difficult.

---

## 8. Telemetry System

### 8.1 Pipeline Overview

```
EPROCESS Structures
        ↓
Telemetry Assembler (sub_FFFFF807C1E1DD80)
        ↓
Raw Binary Packet (184+ bytes)
        ↓
XOR Obfuscation (0x90 key on selected fields)
        ↓
Zstd Compression (60-80% reduction)
        ↓
P-256 ECDSA Signature (64 bytes appended)
        ↓
User-Mode Relay (IOCTL)
        ↓
HTTPS POST to *.easyanticheat.net
```

### 8.2 Telemetry Assembler Function

**Function**: `sub_FFFFF807C1E1DD80` (size: 0x844)

**Process**:
```c
// 1. Validate EPROCESS
if (!a1) return;

// 2. Decrypt PsGetCurrentProcess, compare tokens
uint64_t v3 = DecryptFnPtr(&unk_FFFFF807C2068E78);
if (ResolveAndCall(v3) != *(EPROCESS**)(a1 + 56)) return;

// 3. Collect protection flags & session ID
int sessionId = DecryptAndCall(PsGetProcessSessionId);

// 4. Initialize 184-byte packet buffer
InitPacketBuffer(&packet);

// 5. Collect timestamps
uint64_t tickCount = *(uint64_t*)0xFFFFF78000000014;  // KUSER_SHARED_DATA
uint64_t systemTime = DecryptAndCall(KeQuerySystemTime);

// 6. Serialize fields
WriteField(packet, 0x20087C0, EPROCESS+556, 4);  // Protection flags
WriteField(packet, 0x20086F8, &systemTime, 8);   // System time
WriteField(packet, 0x20086C0, &tickCount, 8);    // Tick count
WriteField(packet, 0x2008688, &sessionId, 4);    // Session ID
WriteField(packet, 0x2008658, &imageHash, 4);    // Image name hash
WriteField(packet, 0x2008628, EPROCESS+240, 8);  // VAD/PEB pointer

// 7. Walk module list at EPROCESS+376
WalkModuleList(EPROCESS+376, packet);
```

### 8.3 Packet Structure (184 bytes)

| Offset | Size | Field | Source |
|--------|------|-------|--------|
| 0x00 | 4 | Packet version | Hardcoded |
| 0x04 | 4 | Protection flags | EPROCESS+556 |
| 0x08 | 4 | EPROCESS field [0] | EPROCESS+0 |
| 0x0C | 4 | EPROCESS field [4] | EPROCESS+4 |
| 0x10 | 4 | Parent PID | EPROCESS+64 |
| 0x14 | 4 | Image name hash | EPROCESS+96 (hashed) |
| 0x18 | 8 | System time | KeQuerySystemTime |
| 0x20 | 8 | Tick count | KUSER_SHARED_DATA+0x14 |
| 0x28 | 4 | Session ID | PsGetProcessSessionId |
| 0x30 | 8 | VAD root / PEB | EPROCESS+240 |
| 0x38 | 4 | Module count | Module walk |
| 0x3C | 32 | Module bases 1-4 | Module list entry[0..3] |
| 0x78 | 461 | Module full path | UNICODE_STRING (461 bytes) |
| 0x... | 41 | Binary fingerprint | Custom 41-byte hash |

### 8.4 Module-Level Collection

```c
// Walk linked structure at EPROCESS+376
void* listHead = *(void**)(EPROCESS + 376);
if (listHead) {
    SafeRead(listHead, 60);  // Lock first node
    
    for (int i = 0; i < 8; i++) {
        // XOR decode with 0x90
        decoded[i] = *(BYTE*)(node + 4*i + 28) ^ 0x90;
    }
    
    void* next = decoded_ptr;
    if (next) {
        SafeRead(next, 64);
        void* subStruct = next[5];      // 52 bytes
        void* pathBuffer = next[6];     // 461 bytes
        void* fingerprint = next[7];    // 41 bytes
        
        // Extract up to 4 base addresses
        if (count >= 1) base1 = *(uint64_t*)(subStruct + 20);
        if (count >= 2) base2 = *(uint64_t*)(subStruct + 28);
        // ... etc
    }
}
```

### 8.5 System-Level Data

- Disk serial numbers (ATA direct)
- Volume GUIDs (registry cross-reference)
- Network MAC addresses (NDIS permanent)
- GPU device instance (PnP)
- SMBIOS/BIOS data (firmware tables)
- CPU information (CPUID)
- Windows build number (KUSER_SHARED_DATA)
- System uptime (TickCount)

### 8.6 XOR Obfuscation Layer

```c
// Applied to linked-list node data
*((BYTE*)&decoded + i) = *(BYTE*)(node + 4*i + 28) ^ 0x90;

// Purpose: Tamper-evidence
// If driver patched to skip XOR, server detects invalid telemetry
```

### 8.7 Compression & Encryption

```c
// Zstd compression
Zstd_BuildFreqTable();      // sub_FFFFF807C1E11C00
Zstd_Huffman_AVX2_4stream(); // sub_FFFFF807C1E13100

// P-256 ECDSA signing
P256_ScalarMul();           // sub_FFFFF807C1E226E0

// Output: [compressed_payload | 64_byte_signature]
```

### 8.8 Reporting Frequency

| Event | Interval |
|-------|----------|
| Heartbeat | ~5 seconds |
| Suspicious Event | Immediate |
| Full System Scan | ~30 seconds |
| Game Start | Comprehensive |
| Periodic Callback | Timer DPC |

---

## 9. User-Mode Component (Ring 3)

### 9.1 Two-Layer Architecture

```
Game.exe
    ↓ (EAC SDK)
GameModule.dll
    ↓ (DeviceIoControl)
EasyAntiCheat.exe (or EasyAntiCheat_EOS.exe)
    ↓ (HTTPS)
EAC Backend Servers
```

**Executables**:
- `EasyAntiCheat.exe`: Legacy (pre-EOS)
- `EasyAntiCheat_EOS.exe`: Epic Online Services (post-2021)
- `EasyAntiCheat_Launcher.exe`: Wrapper

### 9.2 Startup Sequence

1. Game starts, loads GameModule.dll
2. SDK spawns EasyAntiCheat.exe child process
3. EAC.exe verifies own signature
4. Loads kernel driver (`NtLoadDriver`)
5. Opens device (`CreateFile`)
6. Handshake IOCTL (Game ID, version, nonce)
7. Registers game PID
8. Starts heartbeat loop (~5s)

### 9.3 Ring3 → Ring0 Communication

**Method**: `DeviceIoControl` with `METHOD_BUFFERED`
- Input: Copied from user to kernel pool
- Output: Kernel writes to pool, copied back to user
- Prevents direct pointer passing

**Heartbeat**:
```c
DWORD heartbeatCode = GetCurrentProcessId() ^ crypto_constant;
DeviceIoControl(hDriver, IOCTL_EAC_HEARTBEAT, 
                &heartbeatCode, sizeof(DWORD),
                &response, sizeof(DWORD), &bytes, NULL);

// Driver verifies:
// 1. Calling PID matches registered EAC service PID
// 2. Crypto value decrypts correctly
// Fail 3× → terminate game
```

### 9.4 User-Mode Anti-Debug

| Check | Method | Bypass |
|-------|--------|--------|
| Debugger present | `IsDebuggerPresent()` | Patch PEB.BeingDebugged |
| Debug port | `NtQueryInformationProcess(ProcessDebugPort)` | Return 0 |
| Heap flags | `NtGlobalFlag` (PEB+0x100) | Clear flags |
| Heap validation | `GetProcessHeap() + 0x70` | Patch flags |
| Timing | `__rdtsc()` + `NtDelayExecution` | Hypervisor intercept |

**Self-Check**: Hashes own .text section periodically; mismatch → crash/report.

### 9.5 Authenticode Verification

**Function**: `sub_FFFFF807C1EAD280` (size: 0x264A / ~9.8KB)

Full X.509/DER parser in kernel:
1. Validates PE magic (`MZ` / `0x5A4D`)
2. Checks `IMAGE_NT_SIGNATURE` (`PE\0\0` / `0x4550`)
3. Validates optional header magic (0x10B=PE32, 0x20B=PE32+)
4. Walks certificate data directory (index 4)
5. Parses WIN_CERTIFICATE (revision 0x0200, type 0x0002)
6. ASN.1/DER decode PKCS#7 SignedData
7. Verifies chain to Microsoft Root CA

**Why In-Kernel**: Prevents `WinVerifyTrust` hooking; no user-mode interception point.

### 9.6 Game File Integrity

- Downloads hash manifest from EAC servers
- SHA-256 hash of game executable and DLLs
- Compares on-disk vs manifest
- Manifest signed with EAC P-256 key

### 9.7 Backend Authentication

```
Client                          Server
  │─── TLS 1.3 + ECDHE ────────────→│
  │←── Server Certificate ──────────┤
  │                                 │
  │─── EAC_HELLO {                  │
  │      game_id,                   │
  │      client_version,            │
  │      session_nonce (32B)        │
  │    } ───────────────────────────→│
  │                                 │
  │←── SERVER_CHALLENGE {           │
  │      server_nonce,              │
  │      challenge_token            │
  │    } ───────────────────────────┤
  │                                 │
  │─── CLIENT_RESPONSE {            │
  │      P256 ECDSA sign(           │
  │        session_nonce ||         │
  │        server_nonce ||          │
  │        hwid_composite           │
  │      )                          │
  │    } ───────────────────────────→│
  │                                 │
  │←── SESSION_OK {                 │
  │      session_key,               │
  │      allowed_flags              │
  │    } ───────────────────────────┤
```

**Key Point**: Private key never leaves kernel; signature computed by driver (`sub_FFFFF807C1E226E0`).

### 9.8 Reporting Responsibilities

| Data | Reporter |
|------|----------|
| Window enumeration | EAC.exe (user-mode) |
| Process list (Ring3 view) | EAC.exe |
| Loaded modules (user-mode) | EAC.exe |
| Hardware IDs | Driver (kernel) |
| Kernel driver list | Driver |
| Handle table analysis | Driver |
| EPROCESS scanning | Driver |
| VAD tree analysis | Driver |
| Telemetry signing | Driver |

### 9.9 Environment Checks (Ring 3)

- Desktop window manager status (`DwmIsCompositionEnabled`)
- Screen capture API (`IDXGIOutputDuplication`)
- Clipboard monitoring (cheat menu patterns)
- Input device enumeration (macro mice)
- Running process names (blacklist)
- Startup registry entries (persistence)
- Service list (framework services)
- Network adapters (VPN/tunnel detection)
- Time zone/locale (region mismatch)

---

## 10. User-Mode Techniques & Gaps

### 10.1 Detection Status Key

| Badge | Meaning |
|-------|---------|
| 🟢 | Undetected — no driver vector |
| 🟡 | Server-side only — behavioral detection possible |
| 🟠 | Partially monitored — low risk with care |

### 10.2 KUSER_SHARED_DATA Timing

**Address**: `0x7FFE0000` (user-mode), `0xFFFFF78000000000` (kernel mirror)

```c
#define KUSER_SHARED_DATA 0x7FFE0000

// Tick count (updates ~15ms)
volatile ULONG* TickCount = (ULONG*)(KUSER_SHARED_DATA + 0x320);

// System time (100ns since 1601)
volatile LARGE_INTEGER* SystemTime = (LARGE_INTEGER*)(KUSER_SHARED_DATA + 0x14);

// Interrupt time (100ns since boot)
volatile LARGE_INTEGER* InterruptTime = (LARGE_INTEGER*)(KUSER_SHARED_DATA + 0x08);
```

**Use**: High-res timing, frame sync, load detection.

### 10.3 Game Base Address Without VM_READ

```c
// PROCESS_QUERY_LIMITED_INFORMATION (0x1000) — not flagged by EAC
HANDLE hGame = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);

PROCESS_BASIC_INFORMATION pbi;
NtQueryInformationProcess(hGame, ProcessBasicInformation, &pbi, sizeof(pbi), NULL);
// pbi.PebBaseAddress → game PEB address

// Also available:
// ProcessImageFileName (exe path)
// ProcessCommandLine (launch args)
// ProcessTimes (CPU usage)
```

### 10.4 SystemHandleInformation Enumeration

```c
// Enumerate handles the GAME holds (outward, not inward)
PSYSTEM_HANDLE_INFORMATION_EX info = ...;
NtQuerySystemInformation(SystemExtendedHandleInformation, info, size, ...);

for (each handle where ProcessId == gamePID) {
    // Reveals: open files, mapped sections, mutexes, events
    // Includes EAC device handle with kernel object address
}
```

### 10.5 ETW (Event Tracing for Windows)

**Passive subscription** — no detection vector.

| Provider | Data |
|----------|------|
| `DxgKrnl` | Frame start/end, GPU queue |
| `Win32k` | Input events |
| `Kernel-Process` | DLL loads |
| `DXGI` | SwapChain Present() |
| `Heap` | Large allocations |

### 10.6 RawInput Interception

```c
RAWINPUTDEVICE rid = {0};
rid.usUsagePage = 0x01;  // Generic Desktop
rid.usUsage = 0x02;      // Mouse (0x06 for keyboard)
rid.dwFlags = RIDEV_INPUTSINK;  // Receive without focus
rid.hwndTarget = hwnd;

RegisterRawInputDevices(&rid, 1, sizeof(rid));
// WM_INPUT receives all mouse/keyboard events
```

**Advantage**: Not a hook (WH_KEYBOARD_LL), not monitored by EAC.

### 10.7 SetWindowsHookEx (WH_SHELL)

```c
// WH_SHELL — NOT monitored by EAC (only WH_KEYBOARD/WH_MOUSE)
HHOOK hHook = SetWindowsHookEx(WH_SHELL, ShellProc, NULL, 0);

// Fires on: window focus changes, creation, destruction
// Use: Detect exact focus-gain/loss timing
```

### 10.8 Shared Memory Sections

```c
// Open by name — no game handle needed
HANDLE hSection = OpenFileMapping(FILE_MAP_READ, FALSE, L"Local\GameSharedMem");
LPVOID view = MapViewOfFile(hSection, FILE_MAP_READ, 0, 0, 0);

// Find names via SystemHandleInformation (Section type)
// NtQueryObject(handle, ObjectNameInformation, ...)
```

### 10.9 Performance Counters (SystemProcessInformation)

```c
// No game handle needed
SYSTEM_PROCESS_INFORMATION* proc = ...;
NtQuerySystemInformation(SystemProcessInformation, proc, size, ...);

// Metrics:
// - WorkingSetPrivateSize (memory spikes)
// - PageFaultCount (allocations)
// - HandleCount (file operations)
// - CycleTime (CPU on specific threads)
```

### 10.10 DWM + GDI Screen Capture

```c
// Get exact game window rect
HWND gameHwnd = FindWindow(NULL, L"Fortnite");
RECT r;
DwmGetWindowAttribute(gameHwnd, DWMWA_EXTENDED_FRAME_BOUNDS, &r, sizeof(r));

// Capture screen area
HDC screenDC = GetDC(NULL);
HDC memDC = CreateCompatibleDC(screenDC);
HBITMAP bmp = CreateCompatibleBitmap(screenDC, width, height);
BitBlt(memDC, 0, 0, width, height, screenDC, r.left, r.top, SRCCOPY);
```

**Note**: Exclusive fullscreen may return black; use `IDXGIOutputDuplication` instead.

### 10.11 SendInput Injection

```c
INPUT in = {0};
in.type = INPUT_MOUSE;
in.mi.dx = deltaX;
in.mi.dy = deltaY;
in.mi.dwFlags = MOUSEEVENTF_MOVE;
SendInput(1, &in, sizeof(INPUT));
```

**Risk**: Server-side behavioral detection (inhuman precision).

### 10.12 VirtualQueryEx (Layout Without Reading)

```c
// PROCESS_QUERY_INFORMATION (0x0400) — low risk
// PROCESS_QUERY_LIMITED_INFORMATION (0x1000) — safer
HANDLE hGame = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);

MEMORY_BASIC_INFORMATION mbi;
VirtualQueryEx(hGame, address, &mbi, sizeof(mbi));

// Reveals:
// - Module base addresses (combine with known offsets)
// - Private heap regions
// - RWX regions (same check EAC runs)
// - Stack regions (thread count from sizes)
```

---

## 11. Vulnerabilities & Detection Gaps

### 11.1 Severity Legend

| Rating | Meaning |
|--------|---------|
| 🔴 Critical | Complete bypass, practical exploit |
| 🟠 High | Specific layer bypass, requires skill |
| 🟡 Medium | Partial evasion |
| 🟢 Low | Theoretical/exotic hardware |

### 11.2 External Cheat Gaps

#### 🔴 GAP-EXT-01: DMA Hardware Attacks
**Issue**: PCIe device reads physical RAM directly; no software on victim machine.

**Why Missed**: No driver, no handle, no network footprint. EAC has no anti-DMA enumeration.

**Mitigation**: Server-side behavior analysis.

#### 🔴 GAP-EXT-02: Kernel Memory Read (No Handle)
**Issue**: `MmCopyMemory` with EPROCESS pointer requires no handle entry.

**Why Missed**: Handle scanner finds nothing; if driver uses DKOM (unlinked from module list), invisible to module scanner.

**Mitigation**: Physical memory scan for hidden PE images.

#### 🟠 GAP-EXT-03: Handle Pre-Open
**Issue**: Open handle before EAC initializes, close after reading. EAC scan misses window.

**Difficulty**: Medium (requires precise timing).

#### 🟠 GAP-EXT-04: Process Name Whitelisting
**Issue**: EAC whitelists by image name (NVIDIA overlay, etc.). Naming cheat to match whitelist may bypass initial flag.

**Complication**: Path and signature checks likely secondary validation.

### 11.3 Internal Cheat Gaps

#### 🔴 GAP-INJ-01: VAD Node DKOM
**Issue**: Kernel driver manipulates VAD tree directly — unlinks injected region or changes type to "mapped image".

**Difficulty**: Very high (BSOD risk), but demonstrated possible.

**Impact**: Defeats primary internal detection mechanism.

#### 🟠 GAP-INJ-02: Early Injection Window
**Issue**: Inject between Windows loader mapping and EAC first scan. If injected DLL is legitimate signed binary with secondary payload, initial scan passes.

#### 🟠 GAP-INJ-03: Thread Pool Hijacking
**Issue**: Queue work to existing thread pool thread (whitelisted start address in ntdll). EAC thread creation callback never fires.

**Mitigation**: Periodic thread IP scanning (polling gap exists).

#### 🟠 GAP-INJ-04: APC After-Execution
**Issue**: APC executes before EAC polls queue; queue empty when checked.

**Mitigation**: Module-appeared-in-PEB detection catches post-facto.

#### 🟡 GAP-INJ-05: Signed DLL Exploit Chain
**Issue**: Load legitimate signed DLL with vulnerability; exploit via ROP/heap spray. EAC sees only legitimate DLL.

### 11.4 Spoofer Gaps

#### 🔴 GAP-SPF-01: DMA Firmware Reprogramming
**Issue**: Physically reflash storage firmware to return custom serial via ATA IDENTIFY.

**Why Missed**: EAC trusts ATA response; no firmware integrity check.

#### 🟠 GAP-SPF-02: SMBIOS Hypervisor Emulation
**Issue**: Type-1 hypervisor intercepts `SystemFirmwareTableInformation` and `MmMapIoSpace` via EPT.

**Difficulty**: Requires custom hypervisor setup (HVPP, SimpleSvm).

#### 🟠 GAP-SPF-03: GPU PnP Registry Modification
**Issue**: `DEVPKEY_Device_InstanceId` comes from PnP registry cache, not direct PCI config.

**Attack**: Modify `HKLM\SYSTEM\CurrentControlSet\Enum\PCI\...` before EAC reads.

**Complication**: Requires SYSTEM + restart.

### 11.5 User-Mode Gaps

#### 🔴 GAP-UM-01: Ring3 Anti-Debug Trivially Bypassed
**Issue**: All user-mode anti-debug checks patchable (`PEB.BeingDebugged`, `NtGlobalFlag`, etc.).

**Impact**: EAC.exe freely debuggable for IOCTL protocol analysis.

#### 🟠 GAP-UM-02: Process Suspension Within Heartbeat Window
**Issue**: Hypervisor pauses EAC for 4.99s (heartbeat is 5s), performs scan, resumes before deadline.

#### 🟠 GAP-UM-03: Window Enumeration Hookable
**Issue**: `EnumWindows` uses user-mode callbacks; hooking can hide overlays from EAC enumeration.

### 11.6 Kernel Architecture Gaps

#### 🟠 GAP-KRN-01: PatchGuard Timing Window
**Issue**: PatchGuard validates every 3-10 minutes. Between validations, kernel structures modifiable.

**Attack**: Modify VAD between EAC scan and PatchGuard validation, restore after.

#### 🟠 GAP-KRN-02: Physical Memory Scan Coverage
**Issue**: Expensive scan likely limited to specific ranges (non-paged pool, driver section).

**Attack**: Driver loads outside typical range or uses paged pool.

#### 🟡 GAP-KRN-03: Static API Constants
**Issue**: Encrypted dispatch constants (e.g., `0x936ACF702E4281A9`) are compile-time static per build.

**Impact**: Once extracted from one build, API mapping known until next rebuild.

### 11.7 Cryptographic Gaps

#### 🟡 GAP-CRY-01: P-256 Key Extraction via Hypervisor
**Issue**: Hypervisor with EPT can breakpoint `P256_ScalarMul` and extract private key from registers.

**Difficulty**: Must avoid EAC hypervisor detection (CPUID bit, vendor string).

#### 🟡 GAP-CRY-02: Telemetry Replay
**Issue**: Signed telemetry prevents forgery, but valid old packets could be replayed if timestamps not strictly enforced server-side.

**Mitigation**: Timestamps signed with packet; server rejects stale timestamps (>N seconds old).

---

## 12. Function Reference

### 12.1 Cryptographic Functions

| Address | Size | Name | Description |
|---------|------|------|-------------|
| `0xFFFFF807C1E21280` | 0x409 | `P256_FieldMul` | 9-limb × 9-limb polynomial multiply |
| `0xFFFFF807C1E2168C` | 0x26C | `P256_FieldReduce` | Modular reduction to P-256 field |
| `0xFFFFF807C1E21900` | 0x91 | `P256_PointAdd_Prep` | Jacobian coordinate conversion |
| `0xFFFFF807C1E21994` | 0x137 | `P256_FieldAdd` | Field addition with carry |
| `0xFFFFF807C1E21ACC` | 0x175 | `P256_FieldSub` | Field subtraction with borrow |
| `0xFFFFF807C1E21C44` | 0x175 | `P256_FieldNeg` | Field negation (p - x) |
| `0xFFFFF807C1E21DC0` | 0x81 | `P256_FieldSqr` | Field squaring (optimized) |
| `0xFFFFF807C1E21E60` | 0x15B | `P256_PointDouble` | Jacobian point doubling |
| `0xFFFFF807C1E21FC0` | 0x17E | `P256_ConvertToAffine` | Jacobian to affine conversion |
| `0xFFFFF807C1E22140` | 0x1F2 | `P256_PointAdd` | Full Jacobian point addition |
| `0xFFFFF807C1E22340` | 0x1D0 | `P256_ConditionalSwap` | Constant-time conditional swap |
| `0xFFFFF807C1E22520` | 0x17E | `P256_FieldInvert` | Field inversion (Fermat's theorem) |
| `0xFFFFF807C1E226A0` | 0x35 | `P256_ScalarMul_Entry` | Scalar multiplication dispatch |
| `0xFFFFF807C1E226E0` | 0x31D | `P256_ScalarMul` | 2-bit NAF constant-time multiply |
| `0xFFFFF807C1E1AF00` | 0x5EB | `NTT_MontgomeryReduce` | NTT with Montgomery reduction |
| `0xFFFFF807C1E1AB00` | 0x3E5 | `NTT_Butterfly` | Cooley-Tukey butterfly |
| `0xFFFFF807C1E1AA80` | 0x68 | `NTT_BitReverse` | Bit-reversal permutation |
| `0xFFFFF807C1E1A7C0` | 0x88 | `NTT_Finalize` | Post-NTT normalization |
| `0xFFFFF807C1E1A850` | 0x149 | `NTT_Setup` | Twiddle factor computation |
| `0xFFFFF807C1E1A640` | 0x17D | `ECDSA_Sign` | ECDSA signing |
| `0xFFFFF807C1E1A490` | 0x1A8 | `ECDSA_Verify` | ECDSA verification |

### 12.2 Compression Functions

| Address | Size | Name | Description |
|---------|------|------|-------------|
| `0xFFFFF807C1E11C00` | 0x2D1 | `Zstd_BuildFreqTable` | Huffman frequency builder |
| `0xFFFFF807C1E11EE0` | 0x579 | `Zstd_Huffman_SSE2` | SSE2 2-stream Huffman |
| `0xFFFFF807C1E12460` | 0x54D | `Zstd_Huffman_AVX2_v1` | AVX2 2-stream Huffman |
| `0xFFFFF807C1E13100` | 0x577 | `Zstd_Huffman_AVX2_4stream` | AVX2 6-stream (15 bytes/iter) |
| `0xFFFFF807C1E129C0` | 0x23A | `Zstd_BlockDecompress` | Block decompression |
| `0xFFFFF807C1E12C00` | 0x2E9 | `Zstd_SequenceDecode` | Literal + match decode |
| `0xFFFFF807C1E12F00` | 0x1FA | `Zstd_FSE_Decode` | Finite State Entropy decode |
| `0xFFFFF807C1E13680` | 0x2DC | `Zstd_BuildHuffmanTree` | Huffman tree construction |
| `0xFFFFF807C1E13960` | 0x28B | `Zstd_AssignCodeLengths` | Canonical code length assignment |
| `0xFFFFF807C1E13C00` | 0x274 | `Zstd_FSE_BuildTable` | FSE table construction |
| `0xFFFFF807C1E13E80` | 0x256 | `Zstd_CompressBlock` | Block compression |
| `0xFFFFF807C1E140E0` | 0x255 | `Zstd_CompressLiterals` | Literal compression |
| `0xFFFFF807C1E30B00` | 0x10C | `Zstd_HeapSiftDown` | Min-heap sift-down |
| `0xFFFFF807C1E30C20` | 0x30F | `Zstd_Quicksort` | Introsort implementation |

### 12.3 Hash Functions

| Address | Size | Name | Description |
|---------|------|------|-------------|
| `0xFFFFF807C1E3A4C0` | 0x11A | `HashContext_Init` | Algorithm selector |
| `0xFFFFF807C1E3BB98` | varies | `SHA512_Init` | SHA-512 initialization |
| `0xFFFFF807C1E3BCCC` | varies | `SHA384_Init` | SHA-384 initialization |
| `0xFFFFF807C1E3A568` | varies | `SHA256_BlockProcess` | SHA-256 compression |
| `0xFFFFF807C1E8D840` | varies | `HashImageName` | Process name hashing |
| `0xFFFFF807C1E28DA0` | 0xC3 | `VerifyModuleSignature` | Authenticode verification |
| `0xFFFFF807C1E29540` | 0x3B | `CheckSignatureResult` | Signature validation |
| `0xFFFFF807C1E2A4E0` | 0xCF | `ComputeModuleFingerprint` | 41-byte fingerprint |

### 12.4 Telemetry & Detection

| Address | Size | Name | Description |
|---------|------|------|-------------|
| `0xFFFFF807C1E1DD80` | 0x844 | `AssembleTelemetryPacket` | Main telemetry builder |
| `0xFFFFF807C1E1E5C4` | 0xA4 | `InitPacketBuffer` | Packet initialization |
| `0xFFFFF807C1E1E668` | varies | `SerializeField_*` | Field serialization (multiple) |
| `0xFFFFF807C1ED4320` | varies | `DecryptFnPtr` | Encrypted pointer resolver |
| `0xFFFFF807C1EBF800` | varies | `SafeStructRead` | Safe kernel memory read |
| `0xFFFFF807C1E17CF0` | 0xF2 | `ModuleEnum_IterNext` | Module list iterator |
| `0xFFFFF807C1E173E0` | 0xFB | `ProcessEnum_IterNext` | Process list iterator |
| `0xFFFFF807C1E16EF0` | 0xF0 | `DispatchTable_Check` | Driver dispatch validation |
| `0xFFFFF807C1E16FE0` | 0xF7 | `SSDT_Validate` | SSDT hook detection |
| `0xFFFFF807C1E18190` | 0x4E | `VAD_WalkNext` | VAD tree traversal |

### 12.5 Driver Lifecycle

| Address | Size | Name | Description |
|---------|------|------|-------------|
| `0xFFFFF807C1F8B8F0` | varies | `DriverEntry` | Driver initialization |
| `0xFFFFF807C1E21180` | 0x7A | `IoCompletionRoutine` | IRP completion |
| `0xFFFFF807C1E211FC` | 0x74 | `IrpDispatch_Create` | IRP_MJ_CREATE handler |
| `0xFFFFF807C1E30600` | varies | `IrpDispatch_DevCtrl` | IOCTL router |
| `0xFFFFF807C1E308C0` | 0x23A | `IrpDispatch_Close` | IRP_MJ_CLOSE |
| `0xFFFFF807C1E50D40` | varies | `DriverUnload` | Cleanup with canary check |
| `0xFFFFF807C1F16DE0` | varies | `FreePoolWrapper` | Pool deallocation |
| `0xFFFFF807C1F201E0` | varies | `ObjectCleanup` | State block destructor |

---

## 13. Global Data Structures

### 13.1 Encrypted Pointer Table

| Address | Size | Name | Decrypted Function |
|---------|------|------|-------------------|
| `0xFFFFF807C2068E78` | 8 | `enc_ptr_slot_0` | PsGetCurrentProcess |
| `0xFFFFF807C2068E88` | 8 | `enc_ptr_slot_1` | Packet serializer |
| `0xFFFFF807C2068EC8` | 8 | `enc_ptr_slot_2` | PsGetProcessSessionId |
| `0xFFFFF807C2068EE8` | 8 | `enc_ptr_slot_3` | KeQuerySystemTime |

### 13.2 State & Configuration

| Address | Size | Name | Description |
|---------|------|------|-------------|
| `0xFFFFF807C206A820` | 1 | `g_bInitialized` | Driver init flag |
| `0xFFFFF807C206A828` | 8 | `g_pStateBlock` | Main state allocation |
| `0xFFFFF807C206A830` | 8 | `g_pWorkQueue` | Work queue object |
| `0xFFFFF807C206A838` | 4 | `g_WorkItem1Active` | Work item 1 flag |
| `0xFFFFF807C206A83C` | 4 | `g_WorkItem2Active` | Work item 2 flag |
| `0xFFFFF807C206AD10` | 8 | `g_pCallback1` | Callback registration 1 |
| `0xFFFFF807C206AD18` | 4 | `g_Callback1Active` | Callback 1 active |
| `0xFFFFF807C206AD20` | 8 | `g_pCallback2` | Callback registration 2 |
| `0xFFFFF807C206AD28` | 4 | `g_Callback2Active` | Callback 2 active |
| `0xFFFFF807C206AD30` | 8 | `g_pCallback3` | Callback registration 3 |
| `0xFFFFF807C206AD38` | 4 | `g_Callback3Active` | Callback 3 active |

### 13.3 Signature Data

| Address | Size | Name | Description |
|---------|------|------|-------------|
| `0xFFFFF807C1FFEE10` | ~512 | `aBin` | Module signature table 1 |
| `0xFFFFF807C1FFEDF0` | ~512 | `aBin_0` | Module signature table 2 |

### 13.4 System Addresses

| Address | Size | Name | Description |
|---------|------|------|-------------|
| `0xFFFFF78000000014` | 4 | `KUSER_SHARED_DATA.TickCountLow` | Direct tick count access |
| `0xFFFFF807C1F8BF80` | 8 | `memset_equivalent` | Zeroing function pointer |
| `0xFFFFF807C1F8BCC0` | varies | `memcpy_equivalent` | Copy function (NTT ops) |

---

## Appendix: Indicators of Compromise (IOC)

| Indicator | Category | Risk Level |
|-----------|----------|------------|
| RWX memory region in game | Memory | 🔴 Critical |
| PE header with no file backing | Memory | 🔴 Critical |
| Thread created from external process | Injection | 🔴 Critical |
| SSDT entry outside ntoskrnl.exe | Kernel Hook | 🔴 Critical |
| Unsigned kernel driver loaded | Driver | 🔴 Critical |
| Driver unlinked from PsLoadedModuleList (DKOM) | Driver | 🔴 Critical |
| Driver dispatch routine outside image | Hook | 🔴 Critical |
| Inline hook in kernel function | Kernel Hook | 🔴 Critical |
| Process opened with VM_READ by suspicious process | Handle | 🟠 High |
| SeDebugPrivilege in non-dev context | Privilege | 🟠 High |
| KUSER_SHARED_DATA tick inconsistency | Timing | 🟠 High |
| Hardware ID inconsistency across sources | HWID | 🟠 High |
| Fake PPL protection | Spoofing | 🟠 High |
| Driver loaded from temp path | Driver | 🟡 Medium |
| Process name matches known cheat | Process | 🟡 Medium |
| Hypervisor bit set in CPUID | VM | 🟡 Medium |

---

*Analysis compiled from static reverse engineering of EAC kernel driver. All addresses relative to base `0xFFFFF807C1E10000`. Function names reconstructed from behavior analysis.*
