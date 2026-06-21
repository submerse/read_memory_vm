#!/usr/bin/env python3
"""
tracker.py — live position tracker.

Strategy:
  1. vtbl=+0x13820330 objects hold world transforms at offset +0x74 (X,Y,Z).
     Find ALL of them via two stable containers at GWorld+0x38e0 and +0x3a68,
     and also via GWorld+0x36f0 → sub+0x38 → sub+0x130.

  2. The vtbl=+0x157d5618 container pair (GWorld+0x38e0, +0x3a68) explicitly
     stores refs to PlayerController (vtbl=+0x136f8e80) and Pawn (vtbl=+0x1374d490)
     objects at these fixed structure offsets (found in investigate.py):
       container+0x148 → PC1,  container+0x158 → Pawn1
       container+0x2d0 → PC2,  container+0x2e0 → Pawn2

  3. For each Pawn (vtbl=+0x1374d490), scan for vtbl=+0x13820330 sub-ptrs
     at offsets +0x1d0 and +0x390 (where position is at +0x74).

  4. Refresh every 2 s, show deltas, run until Ctrl-C.
"""

import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME  = 'FortniteClient-Win64'
GWORLD_OFF   = 0x16c79c18

# vtable offsets relative to module base
VT_XFORM    = 0x13820330   # WorldTransform holder — position at +0x74
VT_PC       = 0x136f8e80   # PlayerController (or pawn type A)
VT_PAWN     = 0x1374d490   # Pawn (or pawn type B, ×4 group)
VT_CONT     = 0x157d5618   # stable container pair at GWorld+0x38e0 / +0x3a68

# Offsets within vtbl=+0x157d5618 container for PC/Pawn pairs
CONT_PAIRS = [(0x148, 0x158), (0x2d0, 0x2e0), (0x298, 0x2a8), (0x3c0, 0x3d0)]

# Within vtbl=+0x136f8e80 (PC) / vtbl=+0x1374d490 (Pawn): offset to xform sub-ptr
# From investigate.py: sub@+0x1d0 and sub@+0x390 → vtbl=+0x13820330
XFORM_PTRS  = [0x1d0, 0x390, 0x38]

# Confirmed path from earlier:
# GWorld+0x36f0 → +0x38 → +0x130 → +0x74 position
ANCHOR_PATH = [0x36f0, 0x38, 0x130]

COORD_RANGE = 600_000.0
Z_MIN, Z_MAX = -5000.0, 80_000.0

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def rf32(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<f", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = ru64(cr3, va)
    if vt and base <= vt < base + size:
        return vt - base
    return None

def read_pos(cr3, xform_va):
    """Read (x,y,z) from vtbl=+0x13820330 object at offset +0x74."""
    x = rf32(cr3, xform_va + 0x74)
    y = rf32(cr3, xform_va + 0x78)
    z = rf32(cr3, xform_va + 0x7c)
    if x is None or y is None or z is None: return None
    import math
    if any(math.isnan(v) or math.isinf(v) for v in [x, y, z]): return None
    return (x, y, z)

def is_real_pos(p):
    if p is None: return False
    x, y, z = p
    return (-COORD_RANGE < x < COORD_RANGE and
            -COORD_RANGE < y < COORD_RANGE and
            Z_MIN < z < Z_MAX and
            (abs(x) > 500 or abs(y) > 500))

def follow_chain(cr3, va, offsets):
    """Follow a chain of 8-byte pointer dereferences."""
    cur = va
    for off in offsets:
        ptr = ru64(cr3, cur + off)
        if not is_heap(ptr): return None
        cur = ptr
    return cur

def gather_xform_vas(cr3, gworld, base, size):
    """
    Collect all vtbl=+0x13820330 objects reachable from GWorld.
    Returns list of (label, xform_va).
    """
    results = []

    # Path 1: GWorld+0x36f0 → +0x38 → +0x130 → WorldTransform
    anchor = follow_chain(cr3, gworld, ANCHOR_PATH)
    if anchor and vtbl_of(cr3, anchor, base, size) == VT_XFORM:
        results.append(("chain36f0", anchor))

    # Path 2: vtbl=+0x157d5618 containers at GWorld+0x38e0, +0x3a68
    for cont_off in (0x38e0, 0x3a68):
        cont_ptr = ru64(cr3, gworld + cont_off)
        if not is_heap(cont_ptr): continue
        vt = vtbl_of(cr3, cont_ptr, base, size)
        if vt != VT_CONT: continue

        for pc_off, pawn_off in CONT_PAIRS:
            pc   = ru64(cr3, cont_ptr + pc_off)
            pawn = ru64(cr3, cont_ptr + pawn_off)

            for obj, tag in ((pc, "PC"), (pawn, "Pawn")):
                if not is_heap(obj): continue
                for xp_off in XFORM_PTRS:
                    xform = ru64(cr3, obj + xp_off)
                    if not is_heap(xform): continue
                    if vtbl_of(cr3, xform, base, size) != VT_XFORM: continue
                    label = f"cont{hex(cont_off)}_{tag}_{hex(xp_off)}"
                    if (label, xform) not in results:
                        results.append((label, xform))

    # Path 3: vtbl=+0x136f8e80 objects directly at GWorld+0x39c8, +0x3b50
    for gw_off in (0x39c8, 0x3b50):
        obj = ru64(cr3, gworld + gw_off)
        if not is_heap(obj): continue
        for xp_off in XFORM_PTRS:
            xform = ru64(cr3, obj + xp_off)
            if not is_heap(xform): continue
            if vtbl_of(cr3, xform, base, size) != VT_XFORM: continue
            results.append((f"pc{hex(gw_off)}_{hex(xp_off)}", xform))

    # Path 4: scan GWorld for ANY vtbl=+0x13820330 sub-objects (1 level deep)
    gw_raw = vm_mem.read_virt(cr3, gworld, 0x5000)
    if gw_raw:
        for off in range(0x28, len(gw_raw) - 8, 8):
            ptr = struct.unpack_from("<Q", gw_raw, off)[0]
            if not is_heap(ptr): continue
            if vtbl_of(cr3, ptr, base, size) != VT_XFORM: continue
            label = f"direct{hex(off)}"
            if (label, ptr) not in results:
                results.append((label, ptr))

    return results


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
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}")
    print(f"[*] Tracking positions — Ctrl-C to stop\n")

    prev = {}
    iteration = 0

    while True:
        gworld = ru64(cr3, base + GWORLD_OFF)
        if not is_heap(gworld):
            print(f"  [!] GWorld invalid"); time.sleep(2); continue

        xforms = gather_xform_vas(cr3, gworld, base, size)
        now = {}
        changed = {}

        for label, xva in xforms:
            pos = read_pos(cr3, xva)
            if pos is None: continue
            now[label] = (xva, pos)
            if label in prev and prev[label][1] != pos:
                changed[label] = pos

        ts = time.strftime("%H:%M:%S")
        print(f"── {ts}  iter={iteration}  GWorld={hex(gworld)}  "
              f"xforms={len(xforms)}  with_pos={len(now)} ──")

        for label, (xva, pos) in sorted(now.items()):
            x, y, z = pos
            real = "*" if is_real_pos(pos) else " "
            delta = "  CHANGED" if label in changed else ""
            print(f"  {real} {label:<30}  va={hex(xva)}  "
                  f"({x:>10.1f}, {y:>10.1f}, {z:>8.1f}){delta}")

        if not now:
            print("  (no readable xform objects)")

        prev = now
        iteration += 1
        time.sleep(2)


if __name__ == "__main__":
    main()
