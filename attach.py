#!/usr/bin/env python3
"""
attach.py — Universal VM process attacher.

1. Auto-detects QEMU PID and RAM base.
2. Lists all Windows processes in the VM.
3. Asks which process to attach by name.
4. Enumerates all loaded modules.
5. Asks which module base address you want.

Run as root: sudo python3 attach.py
"""

import struct
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

# ── EPROCESS offsets (Win10/11 x64) ──────────────────────────────────────────
OFF_DTB      = 0x028
OFF_PID      = 0x440
OFF_FLINK    = 0x448
OFF_NAME     = 0x5A8
OFF_PEB      = 0x550   # EPROCESS.Peb → 64-bit PEB virtual address
LIST_ENTRY_OFF = OFF_FLINK

# ── LDR_DATA_TABLE_ENTRY offsets (64-bit, entry_base = InMemoryFlink - 0x10) ─
OFF_LDR_INMEM_LIST   = 0x020   # PEB_LDR_DATA.InMemoryOrderModuleList.Flink
OFF_LDR_BASE         = 0x030
OFF_LDR_SIZE         = 0x040
OFF_LDR_BASENAME_LEN = 0x058
OFF_LDR_BASENAME_BUF = 0x060


# ── low-level helpers (CR3 passed explicitly — no globals) ────────────────────

def _r64(cr3, va):
    d = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", d)[0] if d else None

def _r32(cr3, va):
    d = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<I", d)[0] if d else None


# ── process list ──────────────────────────────────────────────────────────────

def _read_ep(pa):
    try:
        dtb   = vm_mem.read_u64(pa + OFF_DTB)
        pid   = vm_mem.read_u64(pa + OFF_PID)
        flink = vm_mem.read_u64(pa + OFF_FLINK)
        name  = vm_mem.read_phys(pa + OFF_NAME, 15).rstrip(b"\x00").decode("ascii", errors="replace")
    except Exception:
        return None
    if pid > 0xFFFF or pid % 4 != 0: return None
    if (flink >> 48) != 0xFFFF:       return None
    if dtb == 0 or dtb & 0xFFF:      return None
    return {"pid": int(pid), "cr3": dtb, "flink": flink, "name": name}


_EP_CACHE_FILE = "/tmp/eprocess_cache.txt"

def _find_system_eprocess():
    """
    Scan physical RAM for the System EPROCESS (PID=4, name='System').
    Result is cached in /tmp/eprocess_cache.txt (keyed by QEMU PID) so the
    16 GB scan only runs once per VM boot — subsequent calls return instantly.
    """
    import json

    # Try cache first
    try:
        with open(_EP_CACHE_FILE) as f:
            cache = json.load(f)
        if cache.get("qemu_pid") == vm_mem.QEMU_PID:
            ep_pa     = cache["ep_pa"]
            walk_cr3  = cache["walk_cr3"]
            # Quick sanity: re-validate the cached EPROCESS
            fv = _read_ep(ep_pa)
            if fv and fv["pid"] == 4:
                print(f"[+] System EPROCESS (cached): pa={hex(ep_pa)}  walk_cr3={hex(walk_cr3)}")
                return ep_pa, walk_cr3
            else:
                print("[*] Cache stale — rescanning")
    except Exception:
        pass

    print("[*] Scanning RAM for System EPROCESS ('System\\x00' at EPROCESS+0x5A8)…")
    print("    (scanning 16 GB — takes ~30 s; result will be cached)")

    # Scan in 64 MB chunks with small sleeps to avoid hammering /proc/mem
    import time
    hits = []
    chunk = 0x4000000  # 64 MB
    total = vm_mem.RAM_SIZE
    for start in range(0, total, chunk):
        hits.extend(vm_mem.scan_phys(b"System\x00", start=start, end=min(start + chunk, total)))
        time.sleep(0.005)   # 5 ms pause between chunks — reduces burst pressure
    print(f"[*] Hits: {len(hits)}")

    for h in hits:
        ep_pa = h - OFF_NAME
        if ep_pa < 0:
            continue
        f = _read_ep(ep_pa)
        if not f:
            continue
        if f["pid"] != 4:
            continue
        if not f["name"].startswith("System"):
            continue
        walk_cr3 = f["cr3"] & 0x000FFFFFFFFFF000
        if not walk_cr3:
            continue
        print(f"[+] System EPROCESS: pa={hex(ep_pa)}  walk_cr3={hex(walk_cr3)}")

        # Save to cache
        try:
            import json
            with open(_EP_CACHE_FILE, "w") as cf:
                json.dump({"qemu_pid": vm_mem.QEMU_PID, "ep_pa": ep_pa, "walk_cr3": walk_cr3}, cf)
        except Exception:
            pass

        return ep_pa, walk_cr3

    print("[!] System EPROCESS not found — is Windows running?")
    return None, None


def list_processes():
    """Return list of {name, pid, cr3, ep_pa} for all running processes."""
    anchor_pa, walk_cr3 = _find_system_eprocess()
    if anchor_pa is None:
        raise RuntimeError("Could not find any EPROCESS — is Windows running?")

    procs = []
    seen  = set()

    # Include the anchor EPROCESS itself
    f = _read_ep(anchor_pa)
    if f:
        procs.append({"name": f["name"], "pid": f["pid"], "cr3": f["cr3"], "ep_pa": anchor_pa})

    # Walk the circular ActiveProcessLinks list
    flink = vm_mem.read_u64(anchor_pa + OFF_FLINK)
    start = flink
    while flink not in seen:
        seen.add(flink)
        ep_kva = flink - LIST_ENTRY_OFF
        ep_pa  = vm_mem.va_to_pa(walk_cr3, ep_kva)
        if ep_pa is None:
            break
        f = _read_ep(ep_pa)
        if f is None:
            break
        procs.append({"name": f["name"], "pid": f["pid"], "cr3": f["cr3"], "ep_pa": ep_pa})
        flink = f["flink"]
        if flink == start:
            break

    return procs


# ── module enumeration ────────────────────────────────────────────────────────

def _enum_modules_64(cr3, peb_va):
    ldr_va = _r64(cr3, peb_va + 0x018)
    if not ldr_va: return []
    head   = ldr_va + OFF_LDR_INMEM_LIST
    flink  = _r64(cr3, head)
    mods, seen = [], set()
    while flink and flink != head and flink not in seen:
        seen.add(flink)
        ev   = flink - 0x10
        base = _r64(cr3, ev + OFF_LDR_BASE)
        size = _r32(cr3, ev + OFF_LDR_SIZE)
        nlen = (_r32(cr3, ev + OFF_LDR_BASENAME_LEN) or 0) & 0xFFFF  # USHORT Length only
        nbuf = _r64(cr3, ev + OFF_LDR_BASENAME_BUF)
        name = vm_mem.read_wstr(cr3, nbuf, (nlen or 0) // 2 + 1) if nbuf else ""
        if base and size:
            mods.append({"name": name, "base": base, "size": size})
        flink = _r64(cr3, flink)
    return mods


def _enum_modules_32(cr3, peb32_va):
    ldr_va = _r32(cr3, peb32_va + 0x00C)
    if not ldr_va: return []
    head   = ldr_va + 0x014
    flink  = _r32(cr3, head)
    mods, seen = [], set()
    while flink and flink != head and flink not in seen and flink > 0x1000:
        seen.add(flink)
        ev   = flink - 0x008
        base = _r32(cr3, ev + 0x018)
        size = _r32(cr3, ev + 0x020)
        nlen = struct.unpack("<H", vm_mem.read_virt(cr3, ev + 0x02C, 2) or b"\x00\x00")[0]
        nbuf = _r32(cr3, ev + 0x030)
        name = vm_mem.read_wstr(cr3, nbuf, nlen // 2 + 1) if nbuf else ""
        if base and size:
            mods.append({"name": name, "base": base, "size": size})
        flink = _r32(cr3, flink)
    return mods


def _find_peb32(cr3, image_base):
    """Scan 32-bit VA space for the WOW64 PEB32 matching image_base."""
    pml4_pa  = cr3 & 0x000FFFFFFFFFF000
    pml4_off = vm_mem._pa_to_offset(pml4_pa)
    print(f"[*] Scanning 32-bit VA space for PEB32 (ImageBase={hex(image_base)})…")
    for pi in range(256):
        pml4e = vm_mem.read_u64(pml4_off + pi * 8)
        if not (pml4e & 1): continue
        base_va = pi << 39
        if base_va >= 0x100000000: continue
        pdpt_off = vm_mem._pa_to_offset(pml4e & 0x000FFFFFFFFFF000)
        for di in range(512):
            region = base_va | (di << 30)
            if region >= 0x100000000: break
            pdpte = vm_mem.read_u64(pdpt_off + di * 8)
            if not (pdpte & 1): continue
            end = min(region + 0x40000000, 0x100000000)
            for page in range(region, end, 0x1000):
                d = vm_mem.read_virt(cr3, page, 0x10)
                if not d: continue
                mutant = struct.unpack_from("<I", d, 4)[0]
                img    = struct.unpack_from("<I", d, 8)[0]
                ldr    = struct.unpack_from("<I", d, 12)[0]
                if img == image_base and mutant == 0xFFFFFFFF and 0x10000 < ldr < 0xFFFFFFFF:
                    print(f"[+] PEB32 at {hex(page)}  Ldr={hex(ldr)}")
                    return page
    return None


def _resolve_cr3(ep_pa, obfuscated_cr3, peb64_va):
    """
    Find a CR3 that actually maps peb64_va. Tries in order:
      1. Masked DTB (works if EAC only sets high flag bits)
      2. UserDirectoryTableBase at EPROCESS+0x030 (usually not obfuscated)
      3. vCPU register sampling (catches when the process is scheduled)
    Returns (cr3, source_hint) or (None, None).
    """
    import time

    candidates = []

    # 1. Masked obfuscated DTB — va_to_pa already masks internally, just sanity-check
    masked = obfuscated_cr3 & 0x000FFFFFFFFFF000
    if masked:
        candidates.append((masked, "masked DTB"))

    # 2. UserDirectoryTableBase (KPROCESS+0x030 = EPROCESS+0x030) — maps user-space VAs
    udirbase = vm_mem.read_u64(ep_pa + 0x030) & 0x000FFFFFFFFFF000
    if udirbase and udirbase != masked:
        candidates.append((udirbase, "UserDirectoryTableBase"))

    # The kernel DTB (masked) maps PEB but NOT the full user heap (KPTI).
    # User-mode heap lives at 0x7fe..., PML4 index 0xFF.
    # A user-mode page table has PML4[0xFF] present; kernel DTB does not.

    def has_user_heap_pml4(cr3_phys):
        """True if PML4 entry 0xFF (covers 0x7fe…0x7ff addresses) is present."""
        # cr3_phys is the physical address of the PML4 table.
        entry_pa = cr3_phys + 0xFF * 8
        entry = vm_mem.read_u64(entry_pa)
        return entry is not None and bool(entry & 1)  # present bit

    print(f"[dbg] peb_va={hex(peb64_va)}  DTB_masked={hex(masked)}  UDIRBASE={hex(udirbase)}")

    for cr3_cand, label in candidates:
        if vm_mem.va_to_pa(cr3_cand, peb64_va) is None:
            continue
        if has_user_heap_pml4(cr3_cand):
            print(f"[+] CR3 resolved via {label}: {hex(cr3_cand)} (maps PEB + heap)")
            return cr3_cand, label
        print(f"[!] {label} CR3={hex(cr3_cand)} maps PEB but not heap (kernel page table) — skipping")

    # vCPU sampling: when the process is in user mode the vCPU CR3 register
    # holds the user-mode page table which maps all of user-space including heap.
    print("[*] Sampling vCPU registers for user-mode CR3 (game must be active/in-match)…")
    for attempt in range(15):
        for vcpu_cr3 in vm_mem.get_vcpu_cr3s():
            if vcpu_cr3 in (0, 0x1ad000):
                continue
            if (vm_mem.va_to_pa(vcpu_cr3, peb64_va) is not None and
                    has_user_heap_pml4(vcpu_cr3)):
                print(f"[+] CR3 from vCPU sample: {hex(vcpu_cr3)} (maps PEB + heap)")
                return vcpu_cr3, "vCPU"
        print(f"[*] Attempt {attempt+1}/15 — no matching vCPU CR3 yet")
        time.sleep(1.0)

    return None, None


def get_modules(ep_pa, cr3):
    """
    Given an EPROCESS physical address and CR3, return the full module list.
    Handles both native 64-bit and WOW64 32-bit processes transparently.
    """
    peb64_va = vm_mem.read_u64(ep_pa + OFF_PEB)
    if not peb64_va:
        return []

    working_cr3, _ = _resolve_cr3(ep_pa, cr3, peb64_va)

    if working_cr3 is None:
        print("[!] Could not resolve CR3 — returning empty module list")
        return [], cr3

    cr3 = working_cr3
    mods = _enum_modules_64(cr3, peb64_va)

    # WOW64 detection: wow64.dll in 64-bit module list → real modules are in PEB32
    if any(m["name"].lower() == "wow64.dll" for m in mods):
        img_base = _r64(cr3, peb64_va + 0x010) or 0
        peb32    = _find_peb32(cr3, img_base)
        if peb32:
            mods = _enum_modules_32(cr3, peb32)
        else:
            print("[!] WOW64 process but PEB32 not found — showing 64-bit stub modules")

    return mods, working_cr3


# ── interactive UI ────────────────────────────────────────────────────────────

def pick_process(procs):
    query = input("\nProcess name (partial match): ").strip().lower()
    matches = [p for p in procs if query in p["name"].lower()]
    if not matches:
        print(f"[-] No process matching '{query}'")
        return None
    if len(matches) == 1:
        return matches[0]
    print("\nMultiple matches:")
    for i, p in enumerate(matches):
        print(f"  [{i}] PID={p['pid']:6d}  CR3={hex(p['cr3'])}  {p['name']}")
    idx = input("Select index: ").strip()
    try:
        return matches[int(idx)]
    except (ValueError, IndexError):
        return None


def pick_module(mods):
    query = input("\nModule name to find (partial, or Enter to skip): ").strip().lower()
    if not query:
        return None
    matches = [m for m in mods if query in m["name"].lower()]
    if not matches:
        print(f"[-] No module matching '{query}'")
        return None
    if len(matches) == 1:
        return matches[0]
    for i, m in enumerate(matches):
        print(f"  [{i}] {hex(m['base'])}  {m['name']}")
    idx = input("Select index: ").strip()
    try:
        return matches[int(idx)]
    except (ValueError, IndexError):
        return None


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    # 1. Auto-detect QEMU
    print("[*] Auto-detecting QEMU…")
    pid, ram_base, ram_size = vm_mem.auto_detect()
    print(f"[+] QEMU PID={pid}  RAM_BASE={hex(ram_base)}  RAM_SIZE={hex(ram_size)}")

    # 2. List all processes
    procs = list_processes()
    print(f"\n{'PID':>6}  {'CR3':>18}  Name")
    print(f"{'─'*6}  {'─'*18}  {'─'*25}")
    for p in procs:
        print(f"{p['pid']:>6}  {hex(p['cr3']):>18}  {p['name']}")

    # 3. User selects process
    proc = pick_process(procs)
    if proc is None:
        sys.exit(1)
    print(f"\n[+] Attached: {proc['name']}  PID={proc['pid']}  CR3={hex(proc['cr3'])}")

    # 4. Enumerate modules
    print("[*] Enumerating modules…")
    mods = get_modules(proc["ep_pa"], proc["cr3"])
    if not mods:
        print("[-] No modules found")
        sys.exit(1)

    print(f"\n{'Base':>18}  {'Size':>10}  Name")
    print(f"{'─'*18}  {'─'*10}  {'─'*30}")
    for m in mods:
        print(f"{hex(m['base']):>18}  {hex(m['size']):>10}  {m['name']}")
    print(f"\n[*] {len(mods)} modules total")

    # 5. User picks a specific module
    mod = pick_module(mods)
    if mod:
        print(f"\n[+] {mod['name']}")
        print(f"    Base : {hex(mod['base'])}")
        print(f"    Size : {hex(mod['size'])}")


if __name__ == "__main__":
    main()
