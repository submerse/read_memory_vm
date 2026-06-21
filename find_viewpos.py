#!/usr/bin/env python3
"""
find_viewpos.py — find camera/player position via UE5 LWC (f64 FVectors).

UE5 uses Large World Coordinates: FVector = 3 × float64 = 24 bytes.
The old find_camera.py used f32 (wrong). This version:
  1. Scans GWorld raw memory for TArray<FVector64> pointing to world-scale positions
  2. Scans GWorld raw memory directly for f64 triples with realistic x,y coords
  3. Scans the two known interesting MODULE objects (GW+0x7d8, GW+0x4ad8) for
     f64 position data and rotation data (FRotator = 3×f32, values in -360..360)
  4. Tries to identify ViewLocationsRenderedLastFrame (TArray, cnt=1-3, f64 elems)

"World-scale" = |x| > 500, |y| > 500, 100 < z < 30000 (cm)
Camera position should match pawn world positions (~47000, ~62000 range).
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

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

def valid_f(v):
    return not math.isnan(v) and not math.isinf(v)

def looks_world_f64(x, y, z):
    return (abs(x) > 500 and abs(y) > 500 and
            abs(x) < 4e5 and abs(y) < 4e5 and
            100 < z < 30000)

def looks_rot_f32(p, y, r):
    return (all(abs(v) <= 360 for v in (p, y, r)) and
            any(abs(v) > 0.01 for v in (p, y, r)))

def looks_fov(v):
    return 1 < v < 170


def scan_f64_triples(label, raw, strict=True):
    """
    Scan a raw bytes buffer for f64 triples that look like world positions.
    strict=True: requires |x|>500, |y|>500
    strict=False: requires only z>100
    """
    found = []
    for off in range(0, len(raw) - 24, 8):
        try: x, y, z = struct.unpack_from("<3d", raw, off)
        except: continue
        if not all(valid_f(v) for v in (x, y, z)): continue
        if strict:
            if looks_world_f64(x, y, z):
                found.append((off, x, y, z))
        else:
            if 100 < z < 30000 and abs(x) < 4e5 and abs(y) < 4e5:
                found.append((off, x, y, z))
    return found


def scan_tarray_f64(label, raw, cr3, base, size):
    """
    Scan raw for TArray headers where the data pointer holds f64 FVectors.
    Returns list of (gworld_off, dp, cnt, positions).
    """
    found = []
    for off in range(0, len(raw) - 16, 8):
        dp  = struct.unpack_from("<Q", raw, off)[0]
        cnt = struct.unpack_from("<i", raw, off + 8)[0]
        mx  = struct.unpack_from("<i", raw, off + 12)[0]
        if not is_heap(dp): continue
        if in_mod(dp, base, size): continue
        if not (1 <= cnt <= 8) or mx < cnt or mx > 32: continue

        # Read cnt × 24 bytes (FVector64)
        data = vm_mem.read_virt(cr3, dp, cnt * 24)
        if data is None: continue

        positions = []
        valid = True
        for i in range(cnt):
            try: x, y, z = struct.unpack_from("<3d", data, i * 24)
            except: valid = False; break
            if not all(valid_f(v) for v in (x, y, z)):
                valid = False; break
            positions.append((x, y, z))

        if not valid: continue

        # At least one element must look like a world position (z>100)
        has_world = any(100 < z < 30000 and abs(x) < 4e5 and abs(y) < 4e5
                        for x, y, z in positions)
        if not has_world: continue

        found.append((off, dp, cnt, positions))
        flag = ""
        for x, y, z in positions:
            if looks_world_f64(x, y, z):
                flag = "  ← WORLD SCALE"
                break
        print(f"  {label}+{hex(off):<8}  dp={hex(dp)} cnt={cnt}  data: "
              + "  ".join(f"({x:.1f},{y:.1f},{z:.1f})" for x,y,z in positions)
              + flag)
    return found


def scan_obj_for_viewinfo(cr3, obj_va, base, size, label):
    """
    Scan an object's raw memory for:
    - f64 position triplets (world-scale)
    - f32 rotation triplets nearby
    - f32 fov values nearby
    """
    raw = vm_mem.read_virt(cr3, obj_va, 0x1000)
    if raw is None: return

    pos_hits = scan_f64_triples(label, raw, strict=True)
    if not pos_hits:
        pos_hits = scan_f64_triples(label, raw, strict=False)
        print(f"  [{label}] No strict world-scale f64 pos. Loose hits:")
    else:
        print(f"  [{label}] World-scale f64 positions ({len(pos_hits)}):")

    for off, x, y, z in pos_hits[:10]:
        # Look for rotation (f32 triplet) nearby
        rot_found = []
        for roff in range(max(0, off-16), min(len(raw)-12, off+48), 4):
            try: rp, ry, rr = struct.unpack_from("<3f", raw, roff)
            except: continue
            if looks_rot_f32(rp, ry, rr):
                # Look for fov nearby
                for foff in range(roff+12, min(len(raw)-4, roff+40), 4):
                    try: fov, = struct.unpack_from("<f", raw, foff)
                    except: continue
                    if looks_fov(fov):
                        rot_found.append((roff, rp, ry, rr, foff, fov))
                        break
                if rot_found: break

        if rot_found:
            roff, rp, ry, rr, foff, fov = rot_found[0]
            print(f"    +{hex(off)}  pos=({x:.1f},{y:.1f},{z:.1f})")
            print(f"    +{hex(roff)} rot=({rp:.1f},{ry:.1f},{rr:.1f})  "
                  f"+{hex(foff)} fov={fov:.1f}°  *** VIEW INFO ***")
        else:
            print(f"    +{hex(off)}  pos=({x:.1f},{y:.1f},{z:.1f})  [no rot/fov nearby]")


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
    if raw_gw is None: sys.exit("Cannot read GWorld memory")

    # ── 1. ViewLocationsRenderedLastFrame: TArray<FVector64>, cnt=1-3 ───────────
    print("[1] Scanning GWorld for TArray<FVector64> (ViewLocationsRenderedLastFrame):")
    scan_tarray_f64("GWorld", raw_gw, cr3, base, size)
    print()

    # ── 2. Direct f64 scan of GWorld raw 32KB ────────────────────────────────────
    print("[2] Direct f64 scan of GWorld raw 32KB (world-scale positions):")
    hits = scan_f64_triples("GWorld", raw_gw, strict=True)
    if hits:
        for off, x, y, z in hits[:20]:
            print(f"  GWorld+{hex(off):<8}  ({x:.2f}, {y:.2f}, {z:.2f})")
    else:
        print("  (none with |x|>500, |y|>500, 100<z<30000)")
    print()

    # ── 3. Scan the two interesting MODULE objects from find_camera.py output ───
    # GW+0x7d8 = 0x7ff7452c3060 (vtbl=+0x134ccc60) — many TArrays
    # GW+0x4ad8 = 0x7ff7454faaf0 (vtbl=+0x134ccc60) — valid_sample=4/4 TArrays
    print("[3] Scanning interesting MODULE objects for view info:")
    for gw_off, label in [(0x7d8, "GW+0x7d8"), (0x4ad8, "GW+0x4ad8"),
                           (0x1c8, "GW+0x1c8"), (0x1e78, "GW+0x1e78")]:
        val = struct.unpack_from("<Q", raw_gw, gw_off)[0]
        if not is_heap(val) and not in_mod(val, base, size): continue
        vt = vtbl_of(cr3, val, base, size)
        vt_str = f"vtbl=+{hex(vt)}" if vt else "no-vtbl"
        print(f"\n  {label} = {hex(val)} ({vt_str})")
        scan_obj_for_viewinfo(cr3, val, base, size, label)
    print()

    # ── 4. Scan sub-objects of GW+0x7d8 for view info (2-hop) ───────────────────
    print("[4] Two-hop scan from GW+0x4ad8 sub-pointers:")
    obj_va = struct.unpack_from("<Q", raw_gw, 0x4ad8)[0]
    if is_heap(obj_va) or in_mod(obj_va, base, size):
        obj_raw = vm_mem.read_virt(cr3, obj_va, 0x1000)
        if obj_raw:
            for poff in range(0x28, min(len(obj_raw)-8, 0x800), 8):
                val = struct.unpack_from("<Q", obj_raw, poff)[0]
                if not is_heap(val) and not in_mod(val, base, size): continue
                sub_raw = vm_mem.read_virt(cr3, val, 0x400)
                if not sub_raw: continue
                hits = scan_f64_triples(f"sub+{hex(poff)}", sub_raw, strict=True)
                if hits:
                    for off, x, y, z in hits[:3]:
                        print(f"  GW+0x4ad8→+{hex(poff)}→+{hex(off)}: "
                              f"({x:.1f},{y:.1f},{z:.1f})")

    print("\n[done]")


if __name__ == "__main__":
    main()
