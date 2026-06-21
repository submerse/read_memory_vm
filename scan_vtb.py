#!/usr/bin/env python3
"""
scan_vtb.py — deep investigation of vtbl=+0x13a37d40 actors.

Since there are 37 of them and the match has 37 players, these ARE the player objects.
We've been reading positions as float32.  UE5 LWC stores world positions as double.
This script tries both float AND double reads at every offset, and follows every
sub-pointer, looking for world coordinates.

Also reads GWorld->InternalIndex to help locate GObjects.
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
VT_B        = 0x13a37d40

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def ri32(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<i", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_module(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = ru64(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None

def valid_f(v):
    return not math.isnan(v) and not math.isinf(v) and abs(v) < 1e10

def looks_world_f(x, y, z):
    return abs(x) > 200 and abs(y) > 200 and abs(x) < 4e5 and abs(y) < 4e5 and -2000 < z < 80000

def looks_world_d(x, y, z):
    return abs(x) > 200 and abs(y) > 200 and abs(x) < 4e5 and abs(y) < 4e5 and -2000 < z < 80000

def scan_for_positions(data, label=""):
    """Scan a bytes buffer for float32 and float64 world positions."""
    hits = []

    # float32 triples at 4-byte alignment
    for off in range(0, len(data) - 11, 4):
        try:
            x, y, z = struct.unpack_from("<3f", data, off)
        except: continue
        if not all(valid_f(v) for v in (x, y, z)): continue
        if looks_world_f(x, y, z):
            hits.append((off, "f32", x, y, z))

    # float64 triples at 8-byte alignment
    for off in range(0, len(data) - 23, 8):
        try:
            x, y, z = struct.unpack_from("<3d", data, off)
        except: continue
        if not all(valid_f(v) for v in (x, y, z)): continue
        if looks_world_d(x, y, z):
            hits.append((off, "f64", x, y, z))

    return hits

def gather_vtb_actors(cr3, gworld, base, size):
    actors = {}
    for lv_off, label in ((0x190, "PL"), (0x198, "L2")):
        lv = ru64(cr3, gworld + lv_off)
        if not is_heap(lv) or in_module(lv, base, size): continue
        raw = vm_mem.read_virt(cr3, lv, 0x6000)
        if raw is None: continue
        for off in range(0, len(raw) - 16, 8):
            dp  = struct.unpack_from("<Q", raw, off)[0]
            cnt = struct.unpack_from("<i", raw, off + 8)[0]
            mx  = struct.unpack_from("<i", raw, off + 12)[0]
            if not is_heap(dp) or in_module(dp, base, size): continue
            if not (1 <= cnt <= 500) or mx < cnt or mx > 2000: continue
            for i in range(min(cnt, 200)):
                av = ru64(cr3, dp + i * 8)
                if not is_heap(av) or in_module(av, base, size): continue
                vt = vtbl_of(cr3, av, base, size)
                if vt == VT_B and av not in actors:
                    actors[av] = label
    return actors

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

    # ── Read GWorld's InternalIndex (UObjectBase+0x04) ─────────────────────
    gw_idx = ri32(cr3, gworld + 0x04)
    print(f"[+] GWorld={hex(gworld)}  InternalIndex={gw_idx}")
    print(f"    (if this is a small positive int, GObjects chunk = {gw_idx//65536 if gw_idx and gw_idx>0 else '?'})\n")

    actors = gather_vtb_actors(cr3, gworld, base, size)
    print(f"[+] Found {len(actors)} vtbl=+0x{VT_B:x} actors\n")

    for av, label in list(actors.items())[:10]:
        print(f"{'='*60}")
        print(f"  {label} {hex(av)}")

        # ── 1. Direct scan of actor's first 0x800 bytes ────────────────
        raw = vm_mem.read_virt(cr3, av, 0x800)
        if raw is None:
            print("    UNREADABLE"); continue

        direct_hits = scan_for_positions(raw, "direct")
        if direct_hits:
            print(f"  DIRECT positions in actor body:")
            for off, typ, x, y, z in direct_hits[:6]:
                print(f"    @+{hex(off)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")
        else:
            print(f"  (no world positions directly in actor body [f32+f64])")

        # ── 2. Show ALL heap sub-pointers with vtables + their vtbls ──
        print(f"  Sub-pointers with vtables:")
        seen_subs = set()
        sub_hit_count = 0
        for poff in range(0x28, min(len(raw)-8, 0x500), 8):
            val = struct.unpack_from("<Q", raw, poff)[0]
            if not is_heap(val) or in_module(val, base, size): continue
            if val in seen_subs: continue
            vt = vtbl_of(cr3, val, base, size)
            if vt is None: continue
            seen_subs.add(val)

            # Scan this sub-object for world positions
            sub_raw = vm_mem.read_virt(cr3, val, 0x400)
            sub_hits = scan_for_positions(sub_raw) if sub_raw else []

            tag = ""
            if sub_hits:
                sub_hit_count += 1
                tag = "  ← HAS POSITIONS"

            print(f"    +{hex(poff)} → {hex(val)} vtbl=+{hex(vt)}{tag}")
            for off, typ, x, y, z in sub_hits[:3]:
                print(f"         @+{hex(off)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")

            if sub_hit_count >= 3: break

        if not seen_subs:
            print("    (none)")

        # ── 3. Specifically check +0x108 and +0x128 pointers ──────────
        print(f"  Targeted checks (+0x108, +0x128 as potential pawn/component ptr):")
        for check_off in [0x108, 0x110, 0x118, 0x120, 0x128, 0x130, 0x138, 0x140]:
            if check_off + 8 > len(raw): continue
            ptr = struct.unpack_from("<Q", raw, check_off)[0]
            if not is_heap(ptr):
                v = struct.unpack_from("<d", raw, check_off)[0] if check_off+8<=len(raw) else None
                print(f"    +{hex(check_off)}: non-heap {hex(ptr) if ptr else 0}")
                continue
            sub_raw = vm_mem.read_virt(cr3, ptr, 0x300)
            if sub_raw is None:
                print(f"    +{hex(check_off)}: {hex(ptr)} UNREADABLE")
                continue
            vt = vtbl_of(cr3, ptr, base, size)
            sub_hits = scan_for_positions(sub_raw)
            print(f"    +{hex(check_off)}: {hex(ptr)} vtbl=+{hex(vt) if vt else '?'}"
                  + (f"  → {len(sub_hits)} pos hits" if sub_hits else ""))
            for off2, typ, x, y, z in sub_hits[:2]:
                print(f"         @+{hex(off2)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")

        print()

    print("[done]")

if __name__ == "__main__":
    main()
