#!/usr/bin/env python3
"""
walk_levels.py — walk UWorld::Levels (TArray<ULevel*>) in C1's GWorld
and find actor lists with real game-world positions.

C1: global +0x16b978e8, GWorld=0x7fe8a7b91360
Levels TArray confirmed at UWorld+0x458 (Count=5, 5/6 valid vtables)
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME  = 'FortniteClient-Win64'
GWORLD_OFF   = 0x16b978e8   # C1 — has Levels TArray at UWorld+0x458
LEVELS_OFF   = 0x458        # UWorld offset of TArray<ULevel*>

COORD_MIN, COORD_MAX = -600_000.0, 600_000.0

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def ri32(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<i", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def has_vtable(cr3, va, base, mod_size):
    if not is_heap(va): return False
    vt = ru64(cr3, va)
    return vt is not None and base <= vt < base + mod_size

def is_game_coord(f):
    return isinstance(f, float) and COORD_MIN < f < COORD_MAX and abs(f) > 1.0

def read_position(cr3, actor, base, mod_size):
    """Scan actor for a plausible 3D position (RootComponent→RelativeLocation)."""
    for rc_off in range(0x128, 0x1e0, 8):
        rc = ru64(cr3, actor + rc_off)
        if not is_heap(rc): continue
        if not has_vtable(cr3, rc, base, mod_size): continue
        for loc_off in range(0x110, 0x200, 4):
            raw = vm_mem.read_virt(cr3, rc + loc_off, 12)
            if raw is None: continue
            try:
                fx, fy, fz = struct.unpack_from("<3f", raw)
            except Exception:
                continue
            if is_game_coord(fx) and is_game_coord(fy) and -2000 < fz < 60000:
                return f"({fx:.0f},{fy:.0f},{fz:.0f})"
    return None

def dump_actors(cr3, level_va, label, base, mod_size):
    """Scan a ULevel object for its Actors TArray and print actors with positions."""
    print(f"\n  ─── Level {label}  @{hex(level_va)} ───")

    raw = vm_mem.read_virt(cr3, level_va, 0x400)
    if raw is None:
        print(f"    [!] Cannot read ULevel"); return

    best = None  # (offset, data_ptr, count, valid_count)

    for ao in range(0x80, 0x3F0, 8):
        if ao + 16 > len(raw): break
        dp  = struct.unpack_from("<Q", raw, ao)[0]
        cnt = struct.unpack_from("<i", raw, ao + 8)[0]
        mx  = struct.unpack_from("<i", raw, ao + 12)[0]

        if not is_heap(dp) or dp & 7: continue
        if not (5 <= cnt <= 10000): continue
        if mx < cnt or mx > 50000: continue

        # Check first 8 elements for valid vtables
        valid = 0
        for i in range(min(8, cnt)):
            av = ru64(cr3, dp + i * 8)
            if has_vtable(cr3, av, base, mod_size):
                valid += 1

        if valid < 3: continue

        # Require diversity: at least 2 different vtables
        vtables = set()
        for i in range(min(10, cnt)):
            av = ru64(cr3, dp + i * 8)
            if not is_heap(av): continue
            vt = ru64(cr3, av)
            if vt and base <= vt < base + mod_size:
                vtables.add(vt)

        if len(vtables) < 2: continue

        print(f"    Actors candidate @ULevel+{hex(ao)}: Count={cnt} Max={mx} "
              f"valid={valid}/8 vtables={len(vtables)} unique")

        # Print first 20 actors with position search
        positioned = 0
        printed_count = 0
        for i in range(min(60, cnt)):
            av = ru64(cr3, dp + i * 8)
            if not is_heap(av): continue
            vt = ru64(cr3, av)
            if vt is None or not (base <= vt < base + mod_size): continue

            pos = read_position(cr3, av, base, mod_size)
            if pos:
                positioned += 1
                print(f"      actor[{i:3d}] {hex(av)}  vtbl={hex(vt)}  pos={pos}")
                printed_count += 1
                if printed_count >= 20: break

        print(f"    → {positioned} actors with non-zero game-world position (in first 60)")

        if best is None or valid > best[3]:
            best = (ao, dp, cnt, valid)

    if best is None:
        print(f"    [!] No valid actors array found at this level")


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
    print(f"[+] Module base={hex(base)}  size={hex(size)}  CR3={hex(cr3)}")

    gworld = ru64(cr3, base + GWORLD_OFF)
    if not is_heap(gworld):
        print(f"[-] GWorld invalid: {hex(gworld) if gworld else 'nil'}"); sys.exit(1)
    print(f"[+] GWorld (C1) = {hex(gworld)}")

    # Read Levels TArray at UWorld+0x458
    r = vm_mem.read_virt(cr3, gworld + LEVELS_OFF, 16)
    if r is None:
        print(f"[-] Cannot read Levels TArray at UWorld+{hex(LEVELS_OFF)}"); sys.exit(1)

    dp  = struct.unpack_from("<Q", r, 0)[0]
    cnt = struct.unpack_from("<i", r, 8)[0]
    mx  = struct.unpack_from("<i", r, 12)[0]
    print(f"[+] Levels TArray: Data={hex(dp)}  Count={cnt}  Max={mx}")

    if not is_heap(dp) or cnt <= 0 or cnt > 200:
        print("[-] Levels TArray looks invalid"); sys.exit(1)

    print(f"\n[*] Walking {cnt} levels…")
    for i in range(cnt):
        level_va = ru64(cr3, dp + i * 8)
        if not is_heap(level_va):
            print(f"\n  Level[{i}]: <invalid ptr>")
            continue
        vt = ru64(cr3, level_va)
        vtag = hex(vt) if vt and base <= vt < base + size else "???"
        dump_actors(cr3, level_va, f"[{i}]", base, size)

    print("\n[done]")


if __name__ == "__main__":
    main()
