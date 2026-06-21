#!/usr/bin/env python3
"""
find_chain.py — Find the PlayerController → CameraManager chain via pawn sub-objects.

Strategy:
  1. Find VT_PAWN local player (the moving one, via 2-snapshot delta)
  2. Dump ALL heap/module pointers in the pawn's first 0x800 bytes + 1 hop each
  3. Print vtable offsets + f32 rotation candidates near FRotator pattern
  4. The PlayerController and CameraManager will be among these sub-objects

Use this output to identify which pawn offset → PlayerController,
then which PlayerController offset → CameraManager.
"""

import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
VT_LEVEL    = 0x13708260
VT_LEVEL2   = 0x13709280
VT_PAWN     = 0x13544a30
MOVE_COMP   = 0x13552be0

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


def collect_pawns(cr3, gworld, base, size):
    found = set()
    seen = set()

    def scan_level(lv_va):
        if lv_va in seen: return []
        seen.add(lv_va)
        subs = []
        raw = vm_mem.read_virt(cr3, lv_va, 0x2800)
        if raw is None: return subs
        for off in range(0x90, min(len(raw)-16, 0x2800), 8):
            dp  = struct.unpack_from("<Q", raw, off)[0]
            cnt = struct.unpack_from("<i", raw, off + 8)[0]
            mx  = struct.unpack_from("<i", raw, off + 12)[0]
            if not is_heap(dp) or in_mod(dp, base, size): continue
            if not (1 <= cnt <= 2000) or mx < cnt or mx > 4000: continue
            first = r8(cr3, dp)
            if not is_heap(first) or in_mod(first, base, size): continue
            if vtbl_of(cr3, first, base, size) is None: continue
            for i in range(min(cnt, 300)):
                av = r8(cr3, dp + i * 8)
                if not is_heap(av): continue
                vt = vtbl_of(cr3, av, base, size)
                if vt == VT_PAWN: found.add(av)
                if vt in (VT_LEVEL, VT_LEVEL2): subs.append(av)
        return subs

    for lv_off in [0x190, 0x198]:
        lv_va = r8(cr3, gworld + lv_off)
        if not is_heap(lv_va): continue
        subs = scan_level(lv_va)
        for sl in subs:
            scan_level(sl)
    return found


def get_pos(cr3, av, base, size):
    cv = r8(cr3, av + 0x70)
    if not is_heap(cv): return None
    if vtbl_of(cr3, cv, base, size) != MOVE_COMP: return None
    r = vm_mem.read_virt(cr3, cv + 0x18, 24)
    if not r: return None
    x, y, z = struct.unpack("<3d", r)
    return (x, y, z) if all(valid_f(v) for v in (x, y, z)) else None


def scan_for_rot(buf):
    """Find f32 triples that look like FRotator (degrees, not unit vectors)."""
    hits = []
    for off in range(0, len(buf) - 12, 4):
        try: p, y, r = struct.unpack_from("<3f", buf, off)
        except: continue
        if not all(valid_f(v) and abs(v) <= 360 for v in (p, y, r)): continue
        if not any(abs(v) > 1.0 for v in (p, y, r)): continue
        norm_sq = p*p + y*y + r*r
        if 0.85 < norm_sq < 1.15: continue  # skip unit vectors
        hits.append((off, p, y, r))
    return hits


def scan_for_worldpos_f32(buf):
    """Find f32 triples that look like world-scale camera positions."""
    hits = []
    for off in range(0, len(buf) - 12, 4):
        try: x, y, z = struct.unpack_from("<3f", buf, off)
        except: continue
        if not all(valid_f(v) for v in (x, y, z)): continue
        if abs(x) > 1000 and abs(y) > 1000 and abs(x) < 4e5 and abs(y) < 4e5 and -5000 < z < 30000:
            hits.append((off, x, y, z))
    return hits


def scan_for_fov(buf):
    hits = []
    for off in range(0, len(buf) - 4, 4):
        try: v, = struct.unpack_from("<f", buf, off)
        except: continue
        if 50 < v < 120 and valid_f(v):
            hits.append((off, v))
    return hits


def dump_subobject(cr3, va, base, size, label, depth=0):
    indent = "    " * depth
    raw = vm_mem.read_virt(cr3, va, 0x800)
    if raw is None:
        print(f"{indent}  [cannot read]")
        return

    vt = vtbl_of(cr3, va, base, size)
    vt_str = f"+{hex(vt)}" if vt else "?"

    rot_hits = scan_for_rot(raw)
    pos_hits = scan_for_worldpos_f32(raw)
    fov_hits = scan_for_fov(raw)

    flags = []
    if rot_hits:   flags.append(f"ROT({len(rot_hits)})")
    if pos_hits:   flags.append(f"POS({len(pos_hits)})")
    if fov_hits:   flags.append(f"FOV({len(fov_hits)})")

    print(f"{indent}{label}  {hex(va)}  vtbl={vt_str}  size?  {' '.join(flags)}")

    if rot_hits:
        for off, p, y, r in rot_hits[:3]:
            print(f"{indent}  rot @+{hex(off)}: pitch={p:.2f} yaw={y:.2f} roll={r:.2f}")
    if pos_hits:
        for off, x, y, z in pos_hits[:2]:
            print(f"{indent}  pos @+{hex(off)}: ({x:.1f},{y:.1f},{z:.1f})")
    if fov_hits:
        for off, v in fov_hits[:2]:
            print(f"{indent}  fov @+{hex(off)}: {v:.1f}°")

    if depth >= 1:
        return

    # Count sub-pointers for depth=0 objects
    n_sub = 0
    for poff in range(0x28, min(len(raw)-8, 0x600), 8):
        val = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(val): continue
        vt2 = vtbl_of(cr3, val, base, size)
        if vt2 is None: continue
        n_sub += 1

    if n_sub > 0 and (rot_hits or pos_hits or fov_hits):
        # Recurse into sub-objects only if this object looks interesting
        seen2 = set()
        for poff in range(0x28, min(len(raw)-8, 0x600), 8):
            val = struct.unpack_from("<Q", raw, poff)[0]
            if not is_heap(val) or val in seen2: continue
            vt2 = vtbl_of(cr3, val, base, size)
            if vt2 is None: continue
            seen2.add(val)
            sub2 = vm_mem.read_virt(cr3, val, 0x400)
            if sub2 is None: continue
            r2 = scan_for_rot(sub2)
            p2 = scan_for_worldpos_f32(sub2)
            f2 = scan_for_fov(sub2)
            if r2 or p2 or f2:
                dump_subobject(cr3, val, base, size, f"+{hex(poff)}→", depth=1)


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

    print("[*] Finding VT_PAWN actors…")
    for attempt in range(30):
        pawns = collect_pawns(cr3, gworld, base, size)
        if pawns: break
        time.sleep(0.5)
    else:
        sys.exit("[!] No pawns — start an active match first")
    print(f"[+] {len(pawns)} pawns found\n")

    # Identify local player by movement
    print("[*] Snapshots to find local player…")
    snap1 = {av: get_pos(cr3, av, base, size) for av in pawns}
    time.sleep(1.2)
    snap2 = {av: get_pos(cr3, av, base, size) for av in pawns}

    local_pawn = None
    best_delta = 0
    for av in pawns:
        p1, p2 = snap1.get(av), snap2.get(av)
        if not p1 or not p2: continue
        d = math.sqrt(sum((a-b)**2 for a,b in zip(p1, p2)))
        if d > best_delta:
            best_delta, local_pawn = d, av

    if local_pawn is None:
        print("[!] Could not identify local player (nobody moved)")
        print("    Using first pawn instead")
        local_pawn = next(iter(pawns))
    else:
        pos = snap2.get(local_pawn) or snap1.get(local_pawn)
        print(f"[+] Local pawn: {hex(local_pawn)}  Δ={best_delta:.1f}cm  "
              f"pos=({pos[0]:.0f},{pos[1]:.0f},{pos[2]:.0f})\n")

    # ── Full pointer dump of local player pawn ─────────────────────────────────
    print("=" * 72)
    print(f"[*] Scanning pawn {hex(local_pawn)} sub-objects for camera data…")
    print("    (Looking for FRotator degrees + world position + FOV nearby)")
    print("=" * 72)

    raw_pawn = vm_mem.read_virt(cr3, local_pawn, 0x800)
    if raw_pawn is None: sys.exit("Cannot read pawn memory")

    seen = set()
    seen.add(local_pawn)
    candidates = []  # (pawn_off, sub_va, vt)

    for poff in range(0x28, min(len(raw_pawn)-8, 0x7f0), 8):
        val = struct.unpack_from("<Q", raw_pawn, poff)[0]
        if not is_heap(val) or val in seen: continue
        vt = vtbl_of(cr3, val, base, size)
        if vt is None: continue
        seen.add(val)
        candidates.append((poff, val, vt))

    print(f"\n[*] {len(candidates)} heap sub-objects in pawn:\n")

    for poff, sub_va, vt in candidates:
        dump_subobject(cr3, sub_va, base, size, f"pawn+{hex(poff)} →", depth=0)

    # ── Also scan GWorld directly for large interesting objects ─────────────────
    print("\n" + "=" * 72)
    print("[*] Scanning GWorld direct sub-objects for camera data…")
    print("=" * 72 + "\n")

    raw_gw = vm_mem.read_virt(cr3, gworld, 0x800)
    if raw_gw:
        seen_gw = set()
        for off in range(0x28, min(len(raw_gw)-8, 0x7f0), 8):
            val = struct.unpack_from("<Q", raw_gw, off)[0]
            if not is_heap(val) or val in seen_gw: continue
            vt = vtbl_of(cr3, val, base, size)
            if vt is None: continue
            seen_gw.add(val)
            raw_sub = vm_mem.read_virt(cr3, val, 0x800)
            if raw_sub is None: continue
            rot_hits = scan_for_rot(raw_sub)
            pos_hits = scan_for_worldpos_f32(raw_sub)
            fov_hits = scan_for_fov(raw_sub)
            if not (rot_hits or fov_hits): continue
            print(f"  GWorld+{hex(off)} → {hex(val)}  vtbl=+{hex(vt)}")
            for oh, p, y, r in rot_hits[:3]:
                print(f"    rot @+{hex(oh)}: pitch={p:.2f} yaw={y:.2f} roll={r:.2f}")
            for oh, x, y, z in pos_hits[:2]:
                print(f"    pos @+{hex(oh)}: ({x:.1f},{y:.1f},{z:.1f})")
            for oh, v in fov_hits[:2]:
                print(f"    fov @+{hex(oh)}: {v:.1f}°")

    print("\n[done]")
    print("\nLook for: an object with ROT+POS+FOV = APlayerCameraManager or FCachedViewInfo")
    print("The pawn offset that leads to it is pawn→PlayerController→CameraManager")


if __name__ == "__main__":
    main()
