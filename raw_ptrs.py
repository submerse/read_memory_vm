#!/usr/bin/env python3
"""
raw_ptrs.py — Raw dump of GWorld's pointer fields and all TArrays.

Scans 0x2000 bytes of GWorld, no filtering:
  1. All heap pointers with vtables in module (potential PersistentLevel, GameInstance, etc.)
  2. All plausible TArray headers regardless of count or max
  3. For each sub-object with a vtable, scan for actor TArrays (count 1–100000)
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def has_vtable(cr3, va, base, mod_size):
    if not is_heap(va): return False
    vt = ru64(cr3, va)
    return vt is not None and base <= vt < base + mod_size

def scan_for_actors(cr3, obj_va, base, mod_size, label, max_bytes=0x800):
    """Scan obj_va for any TArray that has elements with valid vtables."""
    raw = vm_mem.read_virt(cr3, obj_va, max_bytes)
    if raw is None:
        return

    hits = []
    for off in range(0x28, len(raw) - 16, 8):
        dp  = struct.unpack_from("<Q", raw, off)[0]
        cnt = struct.unpack_from("<i", raw, off + 8)[0]
        mx  = struct.unpack_from("<i", raw, off + 12)[0]

        if not is_heap(dp) or dp & 7: continue
        if not (2 <= cnt <= 100000): continue
        if mx < cnt or mx < 0 or mx > 200000: continue

        valid = 0
        for i in range(min(6, cnt)):
            av = ru64(cr3, dp + i * 8)
            if has_vtable(cr3, av, base, mod_size):
                valid += 1

        if valid < 2: continue
        hits.append((off, dp, cnt, mx, valid))

    if hits:
        print(f"\n  Sub-object {label}:")
        for off, dp, cnt, mx, valid in hits:
            mark = "  ◄◄◄" if valid >= 3 and cnt >= 10 else ""
            print(f"    +{hex(off):<8} Count={cnt:<6} Max={mx:<6} valid={valid}/6{mark}")


def main():
    print("[*] Auto-detecting QEMU…")
    vm_mem.auto_detect()

    print("[*] Finding FortniteClient…")
    procs = list_processes()
    matches = [p for p in procs if 'Fortnite' in p['name']]
    if not matches:
        print("[-] No Fortnite process"); sys.exit(1)
    if len(matches) == 1:
        fort = matches[0]
    else:
        for i, p in enumerate(matches):
            print(f"  [{i}] PID={p['pid']:6d}  {p['name']}")
        idx = input("select: ").strip()
        fort = matches[int(idx)]

    mods, real_cr3 = get_modules(fort['ep_pa'], fort['cr3'])
    if not mods:
        print("[-] CR3 not resolved"); sys.exit(1)
    cr3 = real_cr3

    main_mod = next((m for m in mods if MODULE_NAME in m['name']), None)
    if not main_mod:
        print("[-] Main module not found"); sys.exit(1)

    base = main_mod['base']
    size = main_mod['size']
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}")

    gworld = ru64(cr3, base + GWORLD_OFF)
    if not is_heap(gworld):
        print(f"[-] GWorld invalid"); sys.exit(1)
    print(f"[+] GWorld = {hex(gworld)}\n")

    raw = vm_mem.read_virt(cr3, gworld, 0x2000)
    if raw is None:
        print("[-] Cannot read UWorld"); sys.exit(1)
    print(f"[*] Read {len(raw)} bytes of UWorld")

    # ── 1. All TArray candidates (no count filter) ─────────────────────────────
    print(f"\n{'='*65}")
    print(f"  ALL TArray candidates in UWorld (no count filter)")
    print(f"{'='*65}")
    print(f"  {'Offset':<10} {'Count':>7} {'Max':>7} {'Valid':>6} {'DataPtr'}")
    print(f"  {'-'*60}")
    for off in range(0x28, len(raw) - 16, 8):
        dp  = struct.unpack_from("<Q", raw, off)[0]
        cnt = struct.unpack_from("<i", raw, off + 8)[0]
        mx  = struct.unpack_from("<i", raw, off + 12)[0]

        if not is_heap(dp) or dp & 7: continue
        if not (1 <= cnt <= 200000): continue
        if mx < cnt or mx < 0 or mx > 400000: continue

        valid = 0
        for i in range(min(6, cnt)):
            av = ru64(cr3, dp + i * 8)
            if has_vtable(cr3, av, base, size):
                valid += 1
        if valid == 0: continue

        mark = "  ◄◄◄" if valid >= 3 and cnt >= 10 else ("  ◄" if valid >= 2 else "")
        print(f"  +{hex(off):<9} {cnt:>7} {mx:>7} {valid:>6}   {hex(dp)}{mark}")

    # ── 2. All sub-object pointers (raw UObject* fields) ──────────────────────
    print(f"\n{'='*65}")
    print(f"  Raw pointer fields in UWorld (heap ptr with vtable in module)")
    print(f"{'='*65}")
    seen_ptrs = set()
    for off in range(0x28, len(raw) - 8, 8):
        val = struct.unpack_from("<Q", raw, off)[0]
        if not is_heap(val): continue
        if val in seen_ptrs: continue
        vt = ru64(cr3, val)
        if vt is None or not (base <= vt < base + size): continue
        seen_ptrs.add(val)
        print(f"  +{hex(off):<9} → {hex(val)}  vtbl={hex(vt)}")
        scan_for_actors(cr3, val, base, size, f"+{hex(off)} @ {hex(val)}")

    print("\n[done]")


if __name__ == "__main__":
    main()
