# Host-Side VM Memory Reading — Architecture & Anti-Cheat Bypass

## Overview

Read game process memory from the Arch Linux host without any presence inside the Windows VM. The guest never sees us — no injected DLL, no kernel driver, no debugger attachment.

---

## How It Works

### The Core Idea

QEMU maps the entire guest physical RAM as a single anonymous `mmap` region in its own process address space. Since we're on the host, we can read it via `/proc/<qemu_pid>/mem` with root access. This gives us raw access to every byte of guest physical memory.

The guest doesn't notice because `/proc/mem` reads are completely passive — no VM exits, no vCPU pauses, no interrupts.

### Translating Virtual Addresses

Game data is stored at virtual addresses (VAs). To read them we need to convert VA → physical address using the process's page tables. This is a standard x86-64 4-level page walk:

```
CR3 → PML4 → PDPT → PD → PT → physical address
```

QEMU's guest RAM has a gap (MMIO hole) at 0x80000000–0xFFFFFFFF for PCI devices. We account for this:

```
PA < 0x80000000          → flat offset = PA
PA >= 0x100000000        → flat offset = 0x80000000 + (PA - 0x100000000)
```

### Finding the Game Process

Windows keeps all running processes in a doubly-linked list of `EPROCESS` kernel structures. We:

1. Scan physical RAM for `"System\x00"` → locate the System process EPROCESS
2. Walk `ActiveProcessLinks` (EPROCESS+0x448) to enumerate all processes
3. Match by `ImageFileName` (EPROCESS+0x5A8)

---

## The EAC Problem

Easy Anti-Cheat sets **bit 62** of `EPROCESS.DirectoryTableBase` (EPROCESS+0x028):

```
Real CR3:       0x000000001ad000   ← System process, clean
EAC CR3:        0x4000000448074000  ← bit 62 set, extracted PA lands on kernel data
```

When we extract the physical address with the standard mask (`& 0x000FFFFFFFFFF000`), we get a PA that points to kernel data structures instead of the PML4 page table. The page walk immediately fails — PML4[0] reads back as a kernel VA instead of a page table entry.

This is EAC's only trick against VM-based introspection. It's set once at process creation and never changes.

---

## The Bypass: Read CR3 from the CPU

EAC can corrupt the EPROCESS field, but it **cannot fake the CPU register**. When the game thread is scheduled, the real unobfuscated CR3 is loaded into the CPU's CR3 register. We read it directly from the KVM vCPU state via ioctl:

```python
KVM_GET_SREGS = 0x8138AE83   # _IOR(0xAE, 0x83, struct kvm_sregs)
# CR3 is at byte offset 240 in struct kvm_sregs

for fd in /proc/<qemu_pid>/fd/:
    fcntl.ioctl(fd, KVM_GET_SREGS, buf)
    cr3 = buf[240:248]  # little-endian u64
```

We then verify the CR3 by checking it maps the process's PEB (from EPROCESS+0x550). The one that does is the real CR3 for the game process.

This CR3 doesn't change while the process is alive. We find it once at startup and use it for the entire session.

---

## Why EAC Can't Detect Us

| Detection method | Why it fails against us |
|---|---|
| Scan for injected DLLs | We have no DLLs in the process |
| Check for debugger (IsDebuggerPresent etc.) | We attach no debugger |
| Monitor kernel callbacks (PsSetLoadImageNotifyRoutine etc.) | We don't load anything |
| Scan for suspicious handles | We open no handles to the game process |
| Detect memory reads via EPT hooks | We read host physical memory, not guest VA |
| Network-report suspicious behavior | Nothing to report — we're invisible |

EAC runs inside the VM. We run on the host. There is no communication channel between them.

---

## Runtime Flow

```
1. auto_detect()
   └─ scan /proc/*/cmdline for qemu-system-x86_64
   └─ find largest anon r/w mmap → RAM_BASE

2. list_processes()
   └─ scan_phys("System\x00") → System EPROCESS physical address
   └─ walk ActiveProcessLinks with System CR3
   └─ find game process by ImageFileName

3. get_vcpu_cr3s()  [EAC bypass]
   └─ open each fd in /proc/<qemu_pid>/fd/
   └─ KVM_GET_SREGS ioctl → read CR3 register
   └─ test each CR3: va_to_pa(cr3, peb_va) != None?
   └─ winner = real game CR3

4. get_modules()
   └─ read PEB from EPROCESS+0x550
   └─ walk LDR module list
   └─ return {name, base, size} for each loaded DLL

5. Main loop
   └─ read GObjects → iterate UObjects → filter by class
   └─ read player positions, health, team
   └─ read camera manager → compute view matrix
```

---

## Stack

| Layer | Technology |
|---|---|
| Host OS | Arch Linux, kernel 7.0.12 |
| Hypervisor | QEMU/KVM |
| CPU | AMD Ryzen 9 9950X3D (Zen 5) |
| Guest | Windows 10, EAC-protected UE5 game |
| Memory access | `/proc/<qemu_pid>/mem` + x86-64 page walk |
| Anti-cheat bypass | KVM `KVM_GET_SREGS` ioctl for real CR3 |
| Static analysis | Ghidra (game binary dumped via guestmount) |

---

## Key Pitfalls

- **dump_game.py RAM scan** — scanning 16 GB in a tight loop crashes the host. Get binaries via `guestmount --ro` instead.
- **LDR BaseDllName.Length** must be read as 2 bytes (USHORT), not 4 — reading 4 bytes merges Length+MaximumLength, making the string read request enormous and always return empty.
- **WOW64 detection** — use presence of `wow64.dll` in the 64-bit module list, not `EPROCESS+0x438` (WoW64Process) which EAC may also corrupt.
- **vCPU CR3 sampling** — the game must be scheduled on a vCPU at the moment of sampling. Retry with short sleeps if not found immediately.
- **MMIO hole** — guest PA range 0x80000000–0xFFFFFFFF maps to PCI devices, not RAM. Any PA in this range will crash `_pa_to_offset`.
