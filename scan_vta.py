#!/usr/bin/env python3
"""
scan_vta.py — comprehensive scan of vtbl=+0x13a35960 actors.

Same approach as scan_vtb.py but targets VT_A.  Key questions:
  1. What positions do the 5 actors WITHOUT vtbl=+0x134cbac0 at +0x258 have?
  2. What do the 4× vtbl=+0x134cc4d0 components (at +0x288..+0x2b8 of actor 0x7fe9a261bea0) contain?
  3. Are there positions via sub-objects with NO module vtable (missed by earlier scans)?
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
VT_A        = 0x13a35960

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

def looks_world(x, y, z):
    return abs(x) > 50 and abs(y) > 50 and abs(x) < 4e5 and abs(y) < 4e5 and -2000 < z < 80000

def looks_world_loose(x, y, z):
    """Even looser — any plausible UE5 coordinate."""
    return abs(x) < 5e5 and abs(y) < 5e5 and -5000 < z < 100000 and (abs(x) + abs(y) + abs(z)) > 50

def scan_for_positions(data, loose=False):
    hits = []
    fn = looks_world_loose if loose else looks_world

    # float32 triples at 4-byte alignment
    for off in range(0, len(data) - 11, 4):
        try:
            x, y, z = struct.unpack_from("<3f", data, off)
        except: continue
        if not all(valid_f(v) for v in (x, y, z)): continue
        if fn(x, y, z):
            hits.append((off, "f32", x, y, z))

    # float64 triples at 8-byte alignment
    for off in range(0, len(data) - 23, 8):
        try:
            x, y, z = struct.unpack_from("<3d", data, off)
        except: continue
        if not all(valid_f(v) for v in (x, y, z)): continue
        if fn(x, y, z):
            hits.append((off, "f64", x, y, z))

    return hits

def gather_vta_actors(cr3, gworld, base, size):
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
                if vt == VT_A and av not in actors:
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

    gw_idx = ri32(cr3, gworld + 0x04)
    print(f"[+] GWorld={hex(gworld)}  InternalIndex={gw_idx}  "
          f"GObjects_chunk={gw_idx // 65536 if gw_idx and gw_idx > 0 else '?'}\n")

    actors = gather_vta_actors(cr3, gworld, base, size)
    print(f"[+] Found {len(actors)} vtbl=+0x{VT_A:x} actors\n")

    for av, label in actors.items():
        print(f"{'='*60}")
        print(f"  {label} {hex(av)}")

        raw = vm_mem.read_virt(cr3, av, 0x600)
        if raw is None:
            print("    UNREADABLE"); continue

        # ── 1. Direct scan of actor body (both f32 and f64, LOOSE filter) ──
        direct_hits = scan_for_positions(raw, loose=True)
        if direct_hits:
            print(f"  DIRECT positions in actor body (loose filter):")
            for off, typ, x, y, z in direct_hits[:4]:
                print(f"    @+{hex(off)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")

        # ── 2. All sub-pointers with vtables ──────────────────────────────
        print(f"  Sub-pointers [with module vtable]:")
        seen_ptrs = {}
        for poff in range(0x28, min(len(raw)-8, 0x500), 8):
            val = struct.unpack_from("<Q", raw, poff)[0]
            if not is_heap(val) or in_module(val, base, size): continue
            if val in seen_ptrs: continue
            vt = vtbl_of(cr3, val, base, size)
            if vt is None: continue
            seen_ptrs[val] = (poff, vt)

            sub = vm_mem.read_virt(cr3, val, 0x400)
            hits = scan_for_positions(sub, loose=False) if sub else []

            tag = "  ← HAS POSITIONS" if hits else ""
            print(f"    +{hex(poff)} → {hex(val)} vtbl=+{hex(vt)}{tag}")
            for off, typ, x, y, z in hits[:3]:
                print(f"         @+{hex(off)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")

        # ── 3. Sub-pointers WITHOUT module vtable (potential missed actors) ─
        print(f"  Sub-pointers [NO module vtable — checking for positions]:")
        for poff in range(0x28, min(len(raw)-8, 0x500), 8):
            val = struct.unpack_from("<Q", raw, poff)[0]
            if not is_heap(val) or in_module(val, base, size): continue
            if val in seen_ptrs: continue  # already checked above
            # Try to read as heap object without requiring vtable
            sub = vm_mem.read_virt(cr3, val, 0x300)
            if sub is None: continue
            hits = scan_for_positions(sub, loose=False)
            if hits:
                seen_ptrs[val] = (poff, None)
                print(f"    +{hex(poff)} → {hex(val)} (no mod vtbl) ← HAS POSITIONS")
                for off, typ, x, y, z in hits[:3]:
                    print(f"         @+{hex(off)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")

        # ── 4. Specific component check at known offsets ──────────────────
        print(f"  Key offsets (UObject base at +0x00, common component offsets):")
        for check_off in [0x240, 0x248, 0x250, 0x258, 0x260, 0x268, 0x270, 0x278,
                          0x280, 0x288, 0x290, 0x298, 0x2a0, 0x2a8, 0x2b0, 0x2b8, 0x2c0]:
            if check_off + 8 > len(raw): continue
            ptr = struct.unpack_from("<Q", raw, check_off)[0]
            if not is_heap(ptr):
                continue  # skip non-heap silently
            sub = vm_mem.read_virt(cr3, ptr, 0x300)
            if sub is None: continue
            vt = vtbl_of(cr3, ptr, base, size)
            hits = scan_for_positions(sub, loose=False)
            vt_str = f"vtbl=+{hex(vt)}" if vt else "no-mod-vtbl"
            tag = f"  ← {len(hits)} pos hits" if hits else ""
            print(f"    +{hex(check_off)}: {hex(ptr)} {vt_str}{tag}")
            for off, typ, x, y, z in hits[:2]:
                print(f"         @+{hex(off)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")

        # ── 5. Read InternalIndex of this actor ───────────────────────────
        actor_idx = ri32(cr3, av + 0x04)
        print(f"  InternalIndex={actor_idx}")
        print()

    print("[done]")

if __name__ == "__main__":
    main()
