#!/usr/bin/env python3
"""
deep_scan.py — systematic TArray search on GWorld's heap sub-objects + extended PL scan.

1. For each of the known heap sub-objects in GWorld (vtbl=+0x1374b610, etc.),
   read 0x4000 bytes and find ALL TArrays with Count 20-300 whose elements
   have valid vtables.  Print vtable histogram + position samples.

2. Scan PersistentLevel from offset 0x00 to 0x6000 (previously only 0x600).

3. Deep-dive the vtbl=+0x134cd4a0 objects (one example) — follow 2 levels
   of sub-ptrs to see what's behind them.

Goal: find the PlayerArray (TArray<APlayerState*>, Count ≈ 100) or
      player pawn TArray with real 3D positions.
"""

import struct, sys, os, math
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

def in_module(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = ru64(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None

def is_real_3d(fx, fy, fz):
    if any(math.isnan(v) or math.isinf(v) for v in [fx, fy, fz]): return False
    return abs(fx) > 50 and abs(fy) > 50 and abs(fx) < 5e5 and abs(fy) < 5e5 and fz > 50 and fz < 8e4

def find_3d_pos(data):
    for off in range(0, len(data) - 11, 4):
        try:
            fx, fy, fz = struct.unpack_from("<3f", data, off)
        except Exception: continue
        if is_real_3d(fx, fy, fz):
            return off, fx, fy, fz
    return None


def scan_object_for_arrays(cr3, va, label, base, size,
                            min_count=20, max_count=300, scan_size=0x4000):
    """
    Read scan_size bytes from va, find all TArray candidates with Count in
    [min_count, max_count] whose elements have valid vtables.  For each,
    print vtable histogram of first 8 elements + first 3D position if any.
    """
    raw = vm_mem.read_virt(cr3, va, scan_size)
    if raw is None:
        print(f"  [{label}] UNREADABLE")
        return

    vt = vtbl_of(cr3, va, base, size)
    print(f"\n  [{label}]  va={hex(va)}  vtbl=+{hex(vt) if vt else '?'}")

    found = 0
    for off in range(0, len(raw) - 16, 8):
        dp  = struct.unpack_from("<Q", raw, off)[0]
        cnt = struct.unpack_from("<i", raw, off + 8)[0]
        mx  = struct.unpack_from("<i", raw, off + 12)[0]
        if not is_heap(dp) or in_module(dp, base, size): continue
        if not (min_count <= cnt <= max_count): continue
        if mx < cnt or mx > cnt * 4 or mx > 2000: continue

        # Sample elements
        vtbl_hist = {}
        valid = 0
        for i in range(min(8, cnt)):
            av = ru64(cr3, dp + i * 8)
            if not is_heap(av): continue
            vt2 = vtbl_of(cr3, av, base, size)
            if vt2 is not None:
                vtbl_hist[vt2] = vtbl_hist.get(vt2, 0) + 1
                valid += 1
        if valid < 2: continue

        found += 1
        top = sorted(vtbl_hist.items(), key=lambda x: -x[1])
        vtbl_str = ", ".join(f"+{hex(v)}×{n}" for v, n in top[:3])
        print(f"    @+{hex(off):<6}  Count={cnt:<5} Max={mx:<5}  [{vtbl_str}]")

        # Try to find a 3D position in first 8 elements
        for i in range(min(8, cnt)):
            av = ru64(cr3, dp + i * 8)
            if not is_heap(av): continue
            data2 = vm_mem.read_virt(cr3, av, 0x800)
            if data2 is None: continue
            r = find_3d_pos(data2)
            if r:
                poff, fx, fy, fz = r
                print(f"      elem[{i}] pos@+{hex(poff)}=({fx:.1f},{fy:.1f},{fz:.1f})")
                break
            # one level deeper
            for p2off in range(0x28, min(len(data2) - 8, 0x300), 8):
                ptr2 = struct.unpack_from("<Q", data2, p2off)[0]
                if not is_heap(ptr2) or in_module(ptr2, base, size): continue
                d3 = vm_mem.read_virt(cr3, ptr2, 0x600)
                if d3 is None: continue
                r2 = find_3d_pos(d3)
                if r2:
                    poff2, fx2, fy2, fz2 = r2
                    vt3 = vtbl_of(cr3, ptr2, base, size)
                    print(f"      elem[{i}]→sub@+{hex(p2off)} vtbl=+{hex(vt3) if vt3 else '?'}  "
                          f"pos@+{hex(poff2)}=({fx2:.1f},{fy2:.1f},{fz2:.1f})")
                    break

    if found == 0:
        print(f"    (no TArrays with Count {min_count}-{max_count} found)")


def deep_dive_vtbl_element(cr3, element_va, base, size, label=""):
    """
    Deep-dive one vtbl=+0x134cd4a0 element:
    print its raw memory + follow all sub-ptrs 2 levels.
    """
    vt = vtbl_of(cr3, element_va, base, size)
    print(f"\n  [{label}]  va={hex(element_va)}  vtbl=+{hex(vt) if vt else '?'}")
    raw = vm_mem.read_virt(cr3, element_va, 0x400)
    if raw is None: print("    UNREADABLE"); return

    print("    First 0x80 bytes (hex):")
    for row in range(0, min(0x80, len(raw)), 16):
        chunk = raw[row:row+16]
        h = " ".join(f"{b:02x}" for b in chunk)
        print(f"      +{hex(row):<6}  {h}")

    print(f"    All sub-ptrs (heap, non-module) with vtables:")
    seen = set()
    for off in range(0x28, min(len(raw) - 8, 0x300), 8):
        val = struct.unpack_from("<Q", raw, off)[0]
        if not is_heap(val) or in_module(val, base, size): continue
        if val in seen: continue
        seen.add(val)
        vt2 = vtbl_of(cr3, val, base, size)
        if vt2 is None: continue
        print(f"      +{hex(off):<6}  → {hex(val)}  vtbl=+{hex(vt2)}")

        # Check sub for 3D pos
        d2 = vm_mem.read_virt(cr3, val, 0x600)
        if d2:
            r = find_3d_pos(d2)
            if r:
                poff, fx, fy, fz = r
                print(f"               pos@+{hex(poff)}=({fx:.1f},{fy:.1f},{fz:.1f})")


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

    gworld = ru64(cr3, base + GWORLD_OFF)
    if not is_heap(gworld): sys.exit(1)
    print(f"[+] GWorld={hex(gworld)}\n")

    # ── 1. TArray scan on each heap sub-object from GWorld ──────────────────
    print("=" * 70)
    print("  PART 1: TArray scan on GWorld's heap sub-objects (count 20-300)")
    print("=" * 70)

    gw_raw = vm_mem.read_virt(cr3, gworld, 0x8000)
    heap_subs = {}
    if gw_raw:
        for off in range(0x28, len(gw_raw) - 8, 8):
            val = struct.unpack_from("<Q", gw_raw, off)[0]
            if not is_heap(val) or in_module(val, base, size): continue
            vt = vtbl_of(cr3, val, base, size)
            if vt is None: continue
            if val not in heap_subs:
                heap_subs[val] = (off, vt)

    print(f"  Found {len(heap_subs)} heap sub-objects in GWorld\n")
    for va, (gw_off, vt) in sorted(heap_subs.items(), key=lambda x: x[1][0]):
        scan_object_for_arrays(cr3, va, f"GW+{hex(gw_off)}", base, size,
                               min_count=20, max_count=300, scan_size=0x4000)

    # ── 2. Extended PL scan (0x00 to 0x6000) ───────────────────────────────
    print("\n" + "=" * 70)
    print("  PART 2: Extended PL scan (TArrays with count 2-500, 0x6000 bytes)")
    print("=" * 70)

    pl = ru64(cr3, gworld + 0x190)
    if is_heap(pl) and not in_module(pl, base, size):
        scan_object_for_arrays(cr3, pl, "PL", base, size,
                               min_count=2, max_count=500, scan_size=0x6000)
    else:
        print("  (PL invalid)")

    # Also scan the secondary level
    l2 = ru64(cr3, gworld + 0x198)
    if is_heap(l2) and not in_module(l2, base, size) and l2 != pl:
        scan_object_for_arrays(cr3, l2, "L2", base, size,
                               min_count=2, max_count=500, scan_size=0x6000)

    # ── 3. Deep-dive one vtbl=+0x134cd4a0 element ─────────────────────────
    print("\n" + "=" * 70)
    print("  PART 3: Deep-dive one vtbl=+0x134cd4a0 element")
    print("=" * 70)

    # Read first element of the 4/4-Count78 array
    obj_va   = base + 0x16f2aaf0   # 0x7ff64a9faaf0
    tarray_r = vm_mem.read_virt(cr3, obj_va + 0x728, 16)
    if tarray_r:
        dp  = struct.unpack_from("<Q", tarray_r, 0)[0]
        cnt = struct.unpack_from("<i", tarray_r, 8)[0]
        if is_heap(dp) and cnt > 0:
            print(f"  Count78 array Data={hex(dp)}  Count={cnt}")
            for i in range(min(3, cnt)):
                av = ru64(cr3, dp + i * 8)
                if is_heap(av):
                    deep_dive_vtbl_element(cr3, av, base, size, f"elem[{i}]")

    print("\n[done]")


if __name__ == "__main__":
    main()
