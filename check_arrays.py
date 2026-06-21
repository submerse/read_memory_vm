#!/usr/bin/env python3
"""
check_arrays.py — investigate the most promising TArrays from find_camera.py.

Targets:
  1. 0x7ff64a9faaf0 TArray@+0x728  Count=78  4/4 valid  (GW+0x4ad8)
  2. 0x7ff64a6264f8 TArray@+0x140  Count=103 2/4 valid  (GW+0x2598)
  3. 0x7ff64a9685a0 TArray@+0x140  Count=82  2/4 valid  (GW+0x2520)
  4. 0x7ff64a7c3060 TArray@+0x658  Count=164 2/4 valid  (GW+0x7d8)
  5. 0x7ff64a9faaf0 TArray@+0x770  Count=162 2/4 valid

For each array element:
  - Print its vtable offset (identify actor type)
  - Scan it and its sub-objects for float triples with |x|>100 AND |y|>100 AND z>100
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME  = 'FortniteClient-Win64'
GWORLD_OFF   = 0x16c79c18

COORD_RANGE  = 500_000.0
Z_MIN_REAL   = 100.0        # player must be >1m off sea level
Z_MAX_REAL   = 80_000.0
XY_MIN_REAL  = 100.0        # ignore near-origin

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_module(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = ru64(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None

def is_real_3d(fx, fy, fz):
    if any(math.isnan(v) or math.isinf(v) for v in [fx, fy, fz]): return False
    return (abs(fx) > XY_MIN_REAL and abs(fy) > XY_MIN_REAL and
            abs(fx) < COORD_RANGE and abs(fy) < COORD_RANGE and
            Z_MIN_REAL < fz < Z_MAX_REAL)

def scan_for_3d_pos(data):
    """Return list of (offset, x, y, z) with real 3D positions."""
    results = []
    for off in range(0, len(data) - 11, 4):
        try:
            fx, fy, fz = struct.unpack_from("<3f", data, off)
        except Exception:
            continue
        if is_real_3d(fx, fy, fz):
            results.append((off, fx, fy, fz))
    return results

def deep_scan_actor(cr3, va, base, size, depth=0, seen=None):
    """
    Scan actor and one level of sub-pointers for 3D positions.
    Returns first found position or None.
    """
    if seen is None: seen = set()
    if va in seen: return None
    seen.add(va)

    raw = vm_mem.read_virt(cr3, va, 0x800)
    if raw is None: return None

    # Direct scan
    for off, fx, fy, fz in scan_for_3d_pos(raw):
        return (off, fx, fy, fz, "direct")

    if depth >= 1: return None

    # Follow heap sub-pointers (non-module)
    for poff in range(0x28, min(len(raw) - 8, 0x400), 8):
        ptr = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(ptr) or in_module(ptr, base, size): continue
        if vtbl_of(cr3, ptr, base, size) is None: continue
        if ptr in seen: continue

        sub = vm_mem.read_virt(cr3, ptr, 0x600)
        if sub is None: continue
        for off, fx, fy, fz in scan_for_3d_pos(sub):
            return (off, fx, fy, fz, f"sub@+{hex(poff)}")

    return None


def investigate_array(cr3, obj_va, tarray_off, label, base, size, max_elems=200):
    """Read TArray from obj_va+tarray_off and scan each element."""
    r = vm_mem.read_virt(cr3, obj_va + tarray_off, 16)
    if r is None:
        print(f"  [{label}] unreadable"); return

    dp  = struct.unpack_from("<Q", r, 0)[0]
    cnt = struct.unpack_from("<i", r, 8)[0]
    mx  = struct.unpack_from("<i", r, 12)[0]
    print(f"\n  [{label}]  obj={hex(obj_va)}  TArray@+{hex(tarray_off)}")
    print(f"    Count={cnt}  Max={mx}  Data={hex(dp) if is_heap(dp) else '?'}")

    if not is_heap(dp) or cnt <= 0:
        print("    (invalid)"); return

    # Tally vtable histogram for first 20
    vtbl_counts = {}
    for i in range(min(cnt, max_elems)):
        av = ru64(cr3, dp + i * 8)
        if not is_heap(av): continue
        vt = vtbl_of(cr3, av, base, size)
        if vt is None: continue
        vtbl_counts[vt] = vtbl_counts.get(vt, 0) + 1

    print(f"    Vtable histogram (top 5):")
    for vt, n in sorted(vtbl_counts.items(), key=lambda x: -x[1])[:5]:
        print(f"      +{hex(vt):<14} × {n}")

    # Scan for 3D positions
    found = 0
    total_scanned = 0
    for i in range(min(cnt, max_elems)):
        av = ru64(cr3, dp + i * 8)
        if not is_heap(av): continue
        vt = vtbl_of(cr3, av, base, size)
        if vt is None: continue
        total_scanned += 1

        result = deep_scan_actor(cr3, av, base, size, depth=1)
        if result:
            pos_off, fx, fy, fz, method = result
            print(f"    [{i:4d}] {hex(av)}  vtbl=+{hex(vt):<12}  "
                  f"({fx:>10.1f},{fy:>10.1f},{fz:>8.1f})  [{method}@+{hex(pos_off)}]")
            found += 1
            if found >= 100: print("    (capped at 100)"); break

    if found == 0:
        print(f"    (no 3D positions found in {total_scanned} actors scanned)")
    else:
        print(f"    → {found} actors with real 3D positions (out of {total_scanned})")


def main():
    print("[*] Auto-detecting…")
    vm_mem.auto_detect()
    procs = list_processes()
    matches = [p for p in procs if 'Fortnite' in p['name']]
    if not matches: sys.exit(1)
    if len(matches) == 1:
        fort = matches[0]
    else:
        for i, p in enumerate(matches):
            print(f"  [{i}] PID={p['pid']:6d}  {p['name']}")
        fort = matches[int(input("select: ").strip())]

    mods, cr3 = get_modules(fort['ep_pa'], fort['cr3'])
    if not mods: sys.exit(1)
    main_mod = next((m for m in mods if MODULE_NAME in m['name']), None)
    if not main_mod: sys.exit(1)
    base, size = main_mod['base'], main_mod['size']
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}\n")

    TARGETS = [
        (0x7ff64a9faaf0, 0x728,  "4/4-Count78"),
        (0x7ff64a9faaf0, 0x770,  "Count162"),
        (0x7ff64a6264f8, 0x140,  "Count103"),
        (0x7ff64a9685a0, 0x140,  "Count82"),
        (0x7ff64a7c3060, 0x658,  "Count164"),
        (0x7ff64a9faaf0, 0x780,  "Count50"),
        (0x7ff64a779930, 0x140,  "Count57"),
    ]

    for obj_va, tarray_off, label in TARGETS:
        # Verify the module object is still valid
        vt = vtbl_of(cr3, obj_va, base, size)
        if vt is None:
            print(f"\n  [{label}] module obj {hex(obj_va)} invalid")
            continue
        investigate_array(cr3, obj_va, tarray_off, label, base, size)

    print("\n[done]")


if __name__ == "__main__":
    main()
