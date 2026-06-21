#!/usr/bin/env python3
"""
find_camera.py — find player position via UWorld::ViewLocationsRenderedLastFrame
and via UWorld's MODULE-resident sub-objects (GameState, GameInstance).

ViewLocationsRenderedLastFrame is a TArray<FVector> in UWorld.
  - Count = 1-3 (one per viewport/view)
  - Data → raw FVector structs (12 bytes each, NO vtable)
  - The camera eye position will have z > 500 cm (player off the ground)

Also scans all MODULE-resident UObject* in GWorld for TArrays with 10-500
elements where elements are heap pointers with vtables (= PlayerArray-like).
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

def rf32(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    if r is None: return None
    v = struct.unpack("<f", r)[0]
    return None if (math.isnan(v) or math.isinf(v)) else v

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_module(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = ru64(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None


# ── 1. Scan GWorld for TArray<FVector> with camera-like contents ──────────────

def scan_fvector_arrays(cr3, gworld, base, size):
    """
    Scan GWorld's raw memory for TArray candidates where data holds FVectors
    with z > 100 cm.  ViewLocationsRenderedLastFrame has Count=1-3.
    """
    print("[*] Scanning GWorld for TArray<FVector> (camera position)…")
    raw = vm_mem.read_virt(cr3, gworld, 0x8000)
    if raw is None: print("  unreadable"); return

    found = []
    for off in range(0, len(raw) - 16, 8):
        dp  = struct.unpack_from("<Q", raw, off)[0]
        cnt = struct.unpack_from("<i", raw, off + 8)[0]
        mx  = struct.unpack_from("<i", raw, off + 12)[0]
        if not is_heap(dp): continue
        if in_module(dp, base, size): continue
        if not (1 <= cnt <= 8): continue
        if mx < cnt or mx > 32: continue

        # Read as raw FVectors (12 bytes each)
        fvec_data = vm_mem.read_virt(cr3, dp, cnt * 12)
        if fvec_data is None: continue

        for i in range(cnt):
            try:
                fx, fy, fz = struct.unpack_from("<3f", fvec_data, i * 12)
            except Exception:
                break
            if math.isnan(fx) or math.isnan(fy) or math.isnan(fz): break
            if math.isinf(fx) or math.isinf(fy) or math.isinf(fz): break
            if abs(fx) < 500000 and abs(fy) < 500000 and 100 < fz < 80000:
                found.append((off, dp, cnt, i, fx, fy, fz))
                print(f"  GWorld+{hex(off):<8}  Count={cnt}  Max={mx}  "
                      f"Data={hex(dp)}  vec[{i}]=({fx:.1f},{fy:.1f},{fz:.1f})  ← CAMERA?")

    if not found:
        print("  (no FVector arrays with z>100 found in GWorld)")
    return found


# ── 2. Scan GWorld's MODULE-resident objects for PlayerArrays ─────────────────

def scan_module_objects(cr3, gworld, base, size):
    """
    For every MODULE-resident UObject* in GWorld, read up to 0x800 bytes
    and look for TArray<UObject*> with Count 5-500 (potential PlayerArray).
    """
    print("\n[*] Scanning MODULE objects in GWorld for PlayerArray-like TArrays…")
    raw = vm_mem.read_virt(cr3, gworld, 0x8000)
    if raw is None: return

    seen = set()
    for off in range(0x28, len(raw) - 8, 8):
        val = struct.unpack_from("<Q", raw, off)[0]
        if not in_module(val, base, size): continue
        vt = vtbl_of(cr3, val, base, size)
        if vt is None: continue
        if val in seen: continue
        seen.add(val)

        # Read the MODULE object
        obj_raw = vm_mem.read_virt(cr3, val, 0x800)
        if obj_raw is None: continue

        for sub_off in range(0x28, len(obj_raw) - 16, 8):
            dp  = struct.unpack_from("<Q", obj_raw, sub_off)[0]
            cnt = struct.unpack_from("<i", obj_raw, sub_off + 8)[0]
            mx  = struct.unpack_from("<i", obj_raw, sub_off + 12)[0]
            if not is_heap(dp): continue
            if in_module(dp, base, size): continue
            if not (5 <= cnt <= 500): continue
            if mx < cnt or mx > 1000: continue

            # Sample first 4 elements — must be heap objects with vtables
            valid = 0
            for i in range(min(4, cnt)):
                av = ru64(cr3, dp + i * 8)
                if av and is_heap(av) and vtbl_of(cr3, av, base, size) is not None:
                    valid += 1

            if valid < 2: continue

            print(f"  GW+{hex(off):<8}  MOD obj {hex(val)} (vtbl=+{hex(vt)})")
            print(f"    TArray@+{hex(sub_off)}  Count={cnt}  Max={mx}  valid_sample={valid}/4")

            # Try to read position from first element
            first = ru64(cr3, dp)
            if is_heap(first) and not in_module(first, base, size):
                # Scan this element for real positions
                elem_raw = vm_mem.read_virt(cr3, first, 0x600)
                if elem_raw:
                    for p_off in range(0, len(elem_raw) - 11, 4):
                        try:
                            fx, fy, fz = struct.unpack_from("<3f", elem_raw, p_off)
                        except Exception:
                            continue
                        if (not math.isnan(fx) and not math.isnan(fy) and
                                abs(fx) > 500 and abs(fy) > 500 and
                                abs(fx) < 500000 and abs(fy) < 500000 and
                                100 < fz < 80000):
                            print(f"    elem[0] {hex(first)}  pos@+{hex(p_off)}=({fx:.1f},{fy:.1f},{fz:.1f})  z>0!")
                            break


# ── 3. Broad GWorld FVector triple scan (z > 100) ─────────────────────────────

def broad_gworld_float_scan(cr3, gworld):
    """
    Scan GWorld's own raw 32KB for FVector triples with z > 100.
    This catches ViewLocationsRenderedLastFrame or other embedded position data.
    """
    print("\n[*] Broad float scan of GWorld raw 32KB for z>100 triples…")
    raw = vm_mem.read_virt(cr3, gworld, 0x8000)
    if raw is None: return

    found = []
    for off in range(0, len(raw) - 11, 4):
        try:
            fx, fy, fz = struct.unpack_from("<3f", raw, off)
        except Exception:
            continue
        if (math.isnan(fx) or math.isnan(fy) or math.isnan(fz) or
                math.isinf(fx) or math.isinf(fy) or math.isinf(fz)):
            continue
        if abs(fx) < 500000 and abs(fy) < 500000 and 100 < fz < 80000:
            found.append((off, fx, fy, fz))

    if found:
        print(f"  Found {len(found)} triples with z>100 in GWorld raw memory:")
        for off, fx, fy, fz in found[:30]:
            print(f"    GWorld+{hex(off):<8}  ({fx:>10.1f}, {fy:>10.1f}, {fz:>8.1f})")
    else:
        print("  (no float triples with z>100 in GWorld's 32KB)")


# ── 4. Scan PL (0x190) raw memory for FVector with z > 100 ───────────────────

def scan_level_floats(cr3, gworld, base, size):
    """Scan PL and secondary level raw 32KB for FVector with z>100."""
    for lv_off, label in ((0x190, "PL"), (0x198, "L2")):
        lv = ru64(cr3, gworld + lv_off)
        if not is_heap(lv) or in_module(lv, base, size): continue
        print(f"\n[*] Float scan (z>100) of {label} ({hex(lv)})…")
        raw = vm_mem.read_virt(cr3, lv, 0x8000)
        if raw is None: print("  unreadable"); continue

        found = []
        for off in range(0, len(raw) - 11, 4):
            try:
                fx, fy, fz = struct.unpack_from("<3f", raw, off)
            except Exception:
                continue
            if (math.isnan(fx) or math.isnan(fy) or math.isnan(fz) or
                    math.isinf(fx) or math.isinf(fy) or math.isinf(fz)):
                continue
            if abs(fx) < 500000 and abs(fy) < 500000 and 100 < fz < 80000:
                found.append((off, fx, fy, fz))

        if found:
            print(f"  {len(found)} triples with z>100:")
            for off, fx, fy, fz in found[:20]:
                print(f"    {label}+{hex(off):<8}  ({fx:>10.1f}, {fy:>10.1f}, {fz:>8.1f})")
        else:
            print("  (none)")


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

    scan_fvector_arrays(cr3, gworld, base, size)
    scan_module_objects(cr3, gworld, base, size)
    broad_gworld_float_scan(cr3, gworld)
    scan_level_floats(cr3, gworld, base, size)

    print("\n[done]")


if __name__ == "__main__":
    main()
