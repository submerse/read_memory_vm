#!/usr/bin/env python3
"""
find_playercontroller.py — scan GWorld's direct heap pointers for APlayerController.

APlayerController is a UObject Actor subclass reachable via UWorld's
PlayerControllerList (a direct APlayerController* in UWorld, not a TArray).

Strategy:
  1. Scan GWorld at every 8-byte offset for heap ptrs with a vtable in-module
  2. For each candidate, check if it looks like an Actor (has an owner ptr,
     has a component at +0x70 or similar, has position data)
  3. Print vtable offsets and rough signatures to identify which one is APC
  4. For promising candidates, scan sub-pointers for APlayerCameraManager
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

VT_PAWN = 0x13544a30  # confirmed

def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_mod(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = r8(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None

def is_rot_triple(p, y, r):
    return (all(not math.isnan(v) and not math.isinf(v) and abs(v) <= 360
                for v in (p, y, r)) and
            any(abs(v) > 0.01 for v in (p, y, r)))


def scan_for_camera_rotation(cr3, obj_va, base, size, label, scan_size=0x4000):
    """
    Scan an object for FMinimalViewInfo signature:
      world-scale position (f32×3) + FRotator (f32×3) + FOV (50-170)
    Returns list of hits.
    """
    raw = vm_mem.read_virt(cr3, obj_va, scan_size)
    if raw is None: return []
    hits = []
    for off in range(0, len(raw)-28, 4):
        try: p, y, r = struct.unpack_from("<3f", raw, off)
        except: continue
        if not is_rot_triple(p, y, r): continue
        # check for FOV within 32 bytes after
        for fov_off in range(off+12, min(len(raw)-4, off+48), 4):
            try: fov, = struct.unpack_from("<f", raw, fov_off)
            except: continue
            if 40 < fov < 130:
                hits.append({
                    'obj': obj_va, 'rot_off': off, 'fov_off': fov_off,
                    'rot': (p, y, r), 'fov': fov,
                    'rot_va': obj_va + off, 'label': label,
                })
                break
    return hits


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

    gworld = r8(cr3, base + GWORLD_OFF)
    if not is_heap(gworld): sys.exit("GWorld invalid")
    print(f"[+] GWorld={hex(gworld)}\n")

    raw_gw = vm_mem.read_virt(cr3, gworld, 0x8000)
    if raw_gw is None: sys.exit("cannot read GWorld")

    print("[*] Scanning GWorld direct sub-objects for APlayerController candidates…")
    print("    (looking for objects with vtable in actor-controller range 0x135..0x142)\n")

    candidates = []
    seen = set()

    for off in range(0x28, min(len(raw_gw)-8, 0x5000), 8):
        val = struct.unpack_from("<Q", raw_gw, off)[0]
        if not is_heap(val) or val in seen: continue
        seen.add(val)
        vt = vtbl_of(cr3, val, base, size)
        if vt is None: continue

        # Actor controller vtables are typically in 0x13500000..0x14200000 range
        # (above VT_PAWN 0x13544a30, include PlayerController, CameraManager, etc.)
        # Filter to reduce noise — skip known level/render vtables
        vt_hi = vt >> 16
        if not (0x1354 <= vt_hi <= 0x1420):
            continue
        if vt == VT_PAWN:
            continue  # skip pawn vtable, we want controller

        candidates.append((off, val, vt))

    if not candidates:
        print("[!] No candidates in 0x135..0x142 vtable range.")
        print("    Dumping ALL GWorld direct sub-objects with vtable:")
        for off in range(0x28, min(len(raw_gw)-8, 0x5000), 8):
            val = struct.unpack_from("<Q", raw_gw, off)[0]
            if not is_heap(val): continue
            vt = vtbl_of(cr3, val, base, size)
            if vt is None: continue
            if val not in seen:
                seen.add(val)
                print(f"  GWorld+{hex(off):6s}  ptr={hex(val)}  vtbl=+{hex(vt)}")
        return

    print(f"[+] Found {len(candidates)} GWorld sub-objects in actor-controller vtable range:\n")
    for off, val, vt in sorted(candidates):
        print(f"  GWorld+{hex(off):6s}  ptr={hex(val)}  vtbl=+{hex(vt)}")

    print("\n[*] Scanning each candidate and its sub-objects for camera rotation + FOV…\n")

    all_hits = []
    for gw_off, obj_va, obj_vt in candidates:
        label = f"GWorld+{hex(gw_off)}({hex(obj_va)},vtbl+{hex(obj_vt)})"

        # Direct scan of the object
        hits = scan_for_camera_rotation(cr3, obj_va, base, size, label)
        for h in hits:
            print(f"  ROT+FOV found in {label}")
            print(f"    rot_va={hex(h['rot_va'])}  rot={h['rot']}  fov={h['fov']:.1f}°  rot_off=+{hex(h['rot_off'])}")

        # Scan its sub-objects for CameraManager
        raw_obj = vm_mem.read_virt(cr3, obj_va, 0x2000)
        if raw_obj is None: continue
        for sub_off in range(0x28, min(len(raw_obj)-8, 0x1000), 8):
            sub_val = struct.unpack_from("<Q", raw_obj, sub_off)[0]
            if not is_heap(sub_val): continue
            sub_vt = vtbl_of(cr3, sub_val, base, size)
            if sub_vt is None: continue
            sub_label = label + f"→+{hex(sub_off)}({hex(sub_val)},vtbl+{hex(sub_vt)})"
            sub_hits = scan_for_camera_rotation(cr3, sub_val, base, size, sub_label)
            for h in sub_hits:
                print(f"  ROT+FOV found in {sub_label}")
                print(f"    rot_va={hex(h['rot_va'])}  rot={h['rot']}  fov={h['fov']:.1f}°  rot_off=+{hex(h['rot_off'])}")
                all_hits.append(h)

    if not all_hits:
        print("\n[!] No (rotation + FOV) pairs found in those objects.")
        print("    Printing all direct sub-object vtables for manual inspection:")
        for gw_off, obj_va, obj_vt in candidates:
            raw_obj = vm_mem.read_virt(cr3, obj_va, 0x1000)
            if raw_obj is None: continue
            sub_seen = set()
            for sub_off in range(0x28, min(len(raw_obj)-8, 0x800), 8):
                sub_val = struct.unpack_from("<Q", raw_obj, sub_off)[0]
                if not is_heap(sub_val) or sub_val in sub_seen: continue
                sub_seen.add(sub_val)
                sub_vt = vtbl_of(cr3, sub_val, base, size)
                if sub_vt:
                    print(f"    GWorld+{hex(gw_off)}→+{hex(sub_off)}  vtbl=+{hex(sub_vt)}")


if __name__ == "__main__":
    main()
