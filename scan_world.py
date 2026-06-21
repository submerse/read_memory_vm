#!/usr/bin/env python3
"""
scan_world.py — scan UWorld for level arrays, then walk loaded levels for actors.

Fortnite's PersistentLevel has only framework actors (GameMode, GameState, etc.).
Player pawns live in streaming levels. This script finds:
  GWorld → Levels / StreamingLevels → each ULevel → Actors TArray

Confirmed: GWorld at module+0x16c79c18, PL@UWorld+0x190, framework actors@PL+0xc8.
"""

import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'

GWORLD_OFF = 0x16c79c18   # confirmed from verify_gworld.py (C5)

COORD_MIN, COORD_MAX = -500_000.0, 500_000.0

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def ri32(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<i", r)[0] if r else None

def rf32(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<f", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def has_valid_vtable(cr3, va, base, mod_size):
    if not is_heap(va): return False
    vt = ru64(cr3, va)
    return vt is not None and base <= vt < base + mod_size

def try_read_tarray(cr3, va):
    """Read TArray header at va: returns (data_ptr, count, maxv) or None."""
    r = vm_mem.read_virt(cr3, va, 16)
    if r is None: return None
    data = struct.unpack_from("<Q", r, 0)[0]
    count = struct.unpack_from("<i", r, 8)[0]
    maxv  = struct.unpack_from("<i", r, 12)[0]
    return (data, count, maxv)

def actors_valid(cr3, data_ptr, count, base, mod_size, required=3):
    """Check that at least `required` of the first 8 elements have valid vtables."""
    valid = 0
    for i in range(min(8, count)):
        av = ru64(cr3, data_ptr + i * 8)
        if has_valid_vtable(cr3, av, base, mod_size):
            valid += 1
    return valid >= required

def read_position(cr3, actor, base, mod_size):
    """Try to find a plausible world position by scanning RootComponent offsets."""
    for rc_off in range(0x130, 0x1a0, 8):
        rc = ru64(cr3, actor + rc_off)
        if not is_heap(rc): continue
        if not has_valid_vtable(cr3, rc, base, mod_size): continue
        for loc_off in (0x11C, 0x128, 0x130, 0x140, 0x148):
            raw = vm_mem.read_virt(cr3, rc + loc_off, 12)
            if raw is None: continue
            fx, fy, fz = struct.unpack_from("<3f", raw)
            if (COORD_MIN < fx < COORD_MAX and COORD_MIN < fy < COORD_MAX
                    and -2000 < fz < 50000 and (abs(fx)+abs(fy)+abs(fz)) > 1):
                return f"({fx:.0f},{fy:.0f},{fz:.0f})"
    return None

def dump_level_actors(cr3, level_va, base, mod_size, label="", actors_off=None):
    """Find and print actors from a ULevel object."""
    if actors_off is not None:
        offsets_to_try = [actors_off]
    else:
        offsets_to_try = list(range(0x80, 0x280, 8))

    for ao in offsets_to_try:
        ta = try_read_tarray(cr3, level_va + ao)
        if ta is None: continue
        data_ptr, count, maxv = ta
        if not is_heap(data_ptr) or data_ptr & 7: continue
        if not (5 <= count <= 5000): continue
        if maxv < count: continue
        if not actors_valid(cr3, data_ptr, count, base, mod_size): continue

        print(f"\n  Level {label}  actors@level+{hex(ao)}  Count={count}  Max={maxv}")
        positioned = 0
        valid = 0
        for i in range(min(30, count)):
            av = ru64(cr3, data_ptr + i * 8)
            if not is_heap(av): continue
            vt = ru64(cr3, av)
            if vt is None or not (base <= vt < base + mod_size): continue
            valid += 1
            pos = read_position(cr3, av, base, mod_size)
            if pos:
                positioned += 1
                if positioned <= 10:
                    print(f"    actor[{i:3d}] {hex(av)}  vtbl={hex(vt)}  pos={pos}")
        if valid > 0:
            print(f"  → {valid}/{min(30,count)} valid vtbl, {positioned} with non-zero position")
        return True  # found actors
    return False


def scan_world_arrays(cr3, gworld, base, mod_size):
    """Scan GWorld object for TArray<ULevel*> or TArray<ULevelStreaming*> candidates."""
    print(f"\n[*] Scanning UWorld={hex(gworld)} for level arrays (offsets 0x40–0x600)…")

    raw = vm_mem.read_virt(cr3, gworld, 0x608)
    if raw is None:
        print("[-] Cannot read UWorld"); return []

    results = []
    for offset in range(0x40, 0x5F0, 8):
        data_ptr = struct.unpack_from("<Q", raw, offset)[0]
        count    = struct.unpack_from("<i", raw, offset + 8)[0]
        maxv     = struct.unpack_from("<i", raw, offset + 12)[0]

        if not is_heap(data_ptr) or data_ptr & 7: continue
        if not (2 <= count <= 500): continue
        if maxv < count or maxv > 10000: continue

        # Check first 5 elements: need ≥3 with valid vtable
        valid = 0
        sample = []
        for i in range(min(5, count)):
            av = ru64(cr3, data_ptr + i * 8)
            if has_valid_vtable(cr3, av, base, mod_size):
                valid += 1
                sample.append(av)
            elif is_heap(av):
                sample.append(av)

        if valid < min(2, count): continue

        # Score by "do elements have a sub-TArray that looks like an actors list?"
        level_score = 0
        actors_off_hint = None
        for av in sample[:3]:
            if not is_heap(av): continue
            for ao in range(0x80, 0x280, 8):
                ta = try_read_tarray(cr3, av + ao)
                if ta is None: continue
                dp2, c2, m2 = ta
                if not is_heap(dp2) or not (5 <= c2 <= 5000) or m2 < c2: continue
                if actors_valid(cr3, dp2, c2, base, mod_size, required=2):
                    level_score += 1
                    actors_off_hint = ao
                    break

        vt0 = ru64(cr3, sample[0]) if sample else None
        vtag = hex(vt0) if vt0 and base <= vt0 < base + mod_size else "???"
        results.append((offset, count, maxv, valid, level_score, actors_off_hint, vtag))

    # Print sorted by level_score desc, then count desc
    results.sort(key=lambda r: (-r[4], -r[3], -r[1]))
    print(f"\n  {'Offset':<10} {'Count':<8} {'Max':<8} {'ValidVtbl':<12} {'LevelScore':<12} {'ActorsOff':<12} vtbl[0]")
    print("  " + "-"*80)
    for offset, count, maxv, valid, level_score, ao_hint, vtag in results[:30]:
        hint = hex(ao_hint) if ao_hint else "—"
        print(f"  +{hex(offset):<9} {count:<8} {maxv:<8} {valid:<12} {level_score:<12} {hint:<12} {vtag}")

    return results


def walk_level_array(cr3, gworld, base, mod_size, world_off, actors_off_hint):
    """Walk GWorld[world_off] as TArray<ULevel*> and dump each level's actors."""
    ta = try_read_tarray(cr3, gworld + world_off)
    if ta is None: return
    data_ptr, count, maxv = ta
    print(f"\n[*] Walking level array at UWorld+{hex(world_off)}: Count={count}")
    for i in range(min(count, 50)):
        av = ru64(cr3, data_ptr + i * 8)
        if not is_heap(av): continue
        vt = ru64(cr3, av)
        vtag = hex(vt) if vt and base <= vt < base + mod_size else "???"
        label = f"[{i}] {hex(av)}  vtbl={vtag}"
        dump_level_actors(cr3, av, base, mod_size, label=label, actors_off=actors_off_hint)
        # Also try LoadedLevel sub-pointer (for ULevelStreaming*)
        for sub_off in (0xb8, 0xc0, 0xc8, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0, 0x100, 0x108, 0x110, 0x118, 0x120):
            sub = ru64(cr3, av + sub_off)
            if not has_valid_vtable(cr3, sub, base, mod_size): continue
            found = dump_level_actors(cr3, sub, base, mod_size,
                                      label=f"[{i}].sub+{hex(sub_off)} {hex(sub)}",
                                      actors_off=actors_off_hint)
            if found: break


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
        print(f"[-] GWorld pointer invalid: {hex(gworld) if gworld else 'nil'}"); sys.exit(1)
    print(f"[+] GWorld = {hex(gworld)}")

    # Phase 1: scan UWorld for level arrays
    results = scan_world_arrays(cr3, gworld, base, size)

    # Phase 2: walk the top-scoring arrays
    top = [(off, ao_hint) for off, count, maxv, valid, level_score, ao_hint, vtag in results if level_score > 0]
    if not top:
        print("\n[!] No level arrays with actor sub-arrays found. Trying all valid-vtbl arrays…")
        top = [(off, ao_hint) for off, count, maxv, valid, level_score, ao_hint, vtag in results[:10]]

    print(f"\n[*] Walking top {len(top)} level array candidates…")
    for world_off, actors_off_hint in top[:5]:
        walk_level_array(cr3, gworld, base, size, world_off, actors_off_hint)

    print("\n[done]")


if __name__ == "__main__":
    main()
