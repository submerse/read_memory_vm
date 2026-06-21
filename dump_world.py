#!/usr/bin/env python3
"""
dump_world.py — two things:

1. Dump ALL TArray candidates in C1's GWorld (0x4000 bytes, no filter),
   so we can see the full picture of what arrays exist.

2. For the 5 ULevelStreaming* objects, follow every pointer field looking
   for a LoadedLevel sub-object that contains actors.
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16b978e8   # C1
LEVELS_OFF  = 0x458        # UWorld+0x458 = TArray<ULevelStreaming*> (5 elements)

COORD_MIN, COORD_MAX = -600_000.0, 600_000.0

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def vtable_ok(cr3, va, base, mod_size):
    if not is_heap(va): return False
    vt = ru64(cr3, va)
    return vt is not None and base <= vt < base + mod_size

def check_tarray_elements(cr3, data_ptr, count, base, mod_size, n=8):
    """Return (valid_count, unique_vtables) for first n elements."""
    valid, vtables = 0, set()
    for i in range(min(n, count)):
        av = ru64(cr3, data_ptr + i * 8)
        if not is_heap(av): continue
        vt = ru64(cr3, av)
        if vt is not None and base <= vt < base + mod_size:
            valid += 1
            vtables.add(vt)
    return valid, vtables

def try_find_actors(cr3, obj_va, base, mod_size, label=""):
    """Scan obj_va for a TArray that has actors with non-zero game positions."""
    raw = vm_mem.read_virt(cr3, obj_va, 0x800)
    if raw is None:
        return False

    for ao in range(0x28, min(len(raw) - 16, 0x7F0), 8):
        dp  = struct.unpack_from("<Q", raw, ao)[0]
        cnt = struct.unpack_from("<i", raw, ao + 8)[0]
        mx  = struct.unpack_from("<i", raw, ao + 12)[0]

        if not is_heap(dp) or dp & 7: continue
        if not (5 <= cnt <= 50000): continue
        if mx < cnt or mx > 100000: continue

        valid, vtbls = check_tarray_elements(cr3, dp, cnt, base, mod_size)
        if valid < 2: continue

        # Check if any of the first 20 actors has a non-zero game position
        pos_found = 0
        for i in range(min(20, cnt)):
            av = ru64(cr3, dp + i * 8)
            if not is_heap(av): continue
            vt = ru64(cr3, av)
            if vt is None or not (base <= vt < base + mod_size): continue
            # Scan for a plausible position
            for rc_off in range(0x128, 0x1d0, 8):
                rc = ru64(cr3, av + rc_off)
                if not is_heap(rc): continue
                if not vtable_ok(cr3, rc, base, mod_size): continue
                for loc_off in (0x11c, 0x128, 0x130, 0x140, 0x150, 0x160):
                    raw2 = vm_mem.read_virt(cr3, rc + loc_off, 12)
                    if raw2 is None: continue
                    try:
                        fx, fy, fz = struct.unpack_from("<3f", raw2)
                    except Exception:
                        continue
                    if (COORD_MIN < fx < COORD_MAX and COORD_MIN < fy < COORD_MAX
                            and -2000 < fz < 60000 and (abs(fx)+abs(fy)+abs(fz)) > 10):
                        pos_found += 1
                        break
                if pos_found: break

        tag = f"  *** {pos_found} POSITIONED ACTORS ***" if pos_found else ""
        print(f"    {label}+{hex(ao)}: Count={cnt} Max={mx} valid={valid} vtbls={len(vtbls)}{tag}")
        if pos_found:
            return True

    return False


def follow_sub_ptrs(cr3, obj_va, base, mod_size, label, depth=0):
    """For a small object, follow all pointer fields looking for actors."""
    raw = vm_mem.read_virt(cr3, obj_va, 0x200)
    if raw is None: return

    for off in range(0x28, min(len(raw) - 8, 0x1F8), 8):
        ptr = struct.unpack_from("<Q", raw, off)[0]
        if not is_heap(ptr): continue
        if not vtable_ok(cr3, ptr, base, mod_size): continue
        # Skip back-pointers into same region
        if abs(ptr - obj_va) < 0x2000: continue

        print(f"    {label}+{hex(off)} → {hex(ptr)}", end="")
        vt = ru64(cr3, ptr)
        if vt: print(f"  vtbl={hex(vt)}", end="")
        print()

        if depth < 1:
            found = try_find_actors(cr3, ptr, base, mod_size, label=f"  sub@{hex(off)}")
            if found:
                print(f"    *** ACTORS FOUND via {label}+{hex(off)} → {hex(ptr)} ***")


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
    print(f"[+] Module base={hex(base)}  CR3={hex(cr3)}")

    gworld = ru64(cr3, base + GWORLD_OFF)
    if not is_heap(gworld):
        print(f"[-] GWorld invalid"); sys.exit(1)
    print(f"[+] GWorld = {hex(gworld)}")

    # ── Part 1: Full TArray dump of GWorld (0x4000 bytes) ──────────────────────
    print(f"\n{'='*70}")
    print(f"  Part 1: All TArray candidates in GWorld (0x4000 bytes)")
    print(f"{'='*70}")

    raw4k = vm_mem.read_virt(cr3, gworld, 0x4000)
    if raw4k:
        print(f"  Read {len(raw4k)} bytes\n")
        print(f"  {'Offset':<10} {'Count':>7} {'Max':>7} {'Valid':>6} {'Vtbls':>6}  DataPtr")
        print(f"  {'-'*70}")
        for off in range(0x28, len(raw4k) - 16, 8):
            dp  = struct.unpack_from("<Q", raw4k, off)[0]
            cnt = struct.unpack_from("<i", raw4k, off + 8)[0]
            mx  = struct.unpack_from("<i", raw4k, off + 12)[0]

            if not is_heap(dp) or dp & 7: continue
            if not (1 <= cnt <= 100000): continue
            if mx < cnt or mx < 0 or mx > 200000: continue

            valid, vtbls = check_tarray_elements(cr3, dp, cnt, base, size, n=6)
            if valid == 0: continue

            flag = " ◄◄◄" if valid >= 3 and len(vtbls) >= 2 and cnt >= 20 else ""
            print(f"  +{hex(off):<9} {cnt:>7} {mx:>7} {valid:>6} {len(vtbls):>6}  {hex(dp)}{flag}")
    else:
        print("  [!] Could not read 0x4000 bytes — trying 0x2000")
        # fallback already covered by probe

    # ── Part 2: PersistentLevel full TArray dump ───────────────────────────────
    pl = ru64(cr3, gworld + 0x198)
    print(f"\n{'='*70}")
    print(f"  Part 2: All TArray candidates in PersistentLevel @ {hex(pl) if is_heap(pl) else 'nil'}")
    print(f"{'='*70}")
    if is_heap(pl):
        raw_pl = vm_mem.read_virt(cr3, pl, 0x1000)
        if raw_pl:
            print(f"  Read {len(raw_pl)} bytes\n")
            print(f"  {'Offset':<10} {'Count':>7} {'Max':>7} {'Valid':>6} {'Vtbls':>6}  DataPtr")
            print(f"  {'-'*70}")
            for off in range(0x28, len(raw_pl) - 16, 8):
                dp  = struct.unpack_from("<Q", raw_pl, off)[0]
                cnt = struct.unpack_from("<i", raw_pl, off + 8)[0]
                mx  = struct.unpack_from("<i", raw_pl, off + 12)[0]
                if not is_heap(dp) or dp & 7: continue
                if not (1 <= cnt <= 100000): continue
                if mx < cnt or mx < 0 or mx > 200000: continue
                valid, vtbls = check_tarray_elements(cr3, dp, cnt, base, size, n=6)
                if valid == 0: continue
                flag = " ◄◄◄" if valid >= 3 and len(vtbls) >= 2 else ""
                print(f"  +{hex(off):<9} {cnt:>7} {mx:>7} {valid:>6} {len(vtbls):>6}  {hex(dp)}{flag}")

    # ── Part 3: Follow sub-pointers in the 5 ULevelStreaming objects ───────────
    print(f"\n{'='*70}")
    print(f"  Part 3: Sub-pointer scan of 5 level objects from UWorld+0x458")
    print(f"{'='*70}")
    r = vm_mem.read_virt(cr3, gworld + LEVELS_OFF, 16)
    if r:
        dp  = struct.unpack_from("<Q", r, 0)[0]
        cnt = struct.unpack_from("<i", r, 8)[0]
        if is_heap(dp) and 0 < cnt <= 50:
            for i in range(cnt):
                level_va = ru64(cr3, dp + i * 8)
                if not is_heap(level_va): continue
                print(f"\n  ULevelStreaming[{i}] @ {hex(level_va)}")
                follow_sub_ptrs(cr3, level_va, base, size, f"LS[{i}]")

    print("\n[done]")


if __name__ == "__main__":
    main()
