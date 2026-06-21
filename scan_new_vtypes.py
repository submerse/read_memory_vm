#!/usr/bin/env python3
"""
scan_new_vtypes.py — scan actors with newly-found vtables for player positions.

L2 sub-level 0x7feb9f58f700 has 22x vtbl=+0x13544a30 — most likely player pawns.
Also checks vtbl=+0x136d4260 (8x in sub-levels 19/20) and vtbl=+0x138fcbc0 (1-2x).

For each actor of these types:
  1. Scan actor body (first 0x500 bytes) for float32 AND float64 world positions
  2. Check ALL heap sub-pointers that have module vtables for positions
  3. Check ALL heap sub-pointers WITHOUT module vtables for positions
  4. Print component offsets so we can build a reliable chain

Safe: no bulk reads >0x500 bytes. Reads are targeted.
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

VT_LEVEL    = 0x13708260
VT_LEVEL2   = 0x13709280
LEVEL_TYPES = {VT_LEVEL, VT_LEVEL2}

# vtables we want to scan
TARGET_VTYPES = {
    0x13544a30: "22x in L2[5] — primary player candidate",
    0x136d4260: "8x in sub-level 19/20",
    0x138fcbc0: "1-2x in sub-levels 3/10/12",
    0x13a35960: "VT_A (our earlier candidate, now 5 found w/o positions)",
}

def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def r16(cr3, va):
    return vm_mem.read_virt(cr3, va, 16)

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_mod(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = r8(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None

def valid_f(v):
    return not math.isnan(v) and not math.isinf(v) and abs(v) < 1e9

def looks_world(x, y, z, loose=False):
    if loose:
        return abs(x) < 5e5 and abs(y) < 5e5 and -5000 < z < 100000 and (abs(x)+abs(y)+abs(z)) > 100
    return abs(x) > 50 and abs(y) > 50 and abs(x) < 5e5 and abs(y) < 5e5 and -5000 < z < 100000

def scan_buf_positions(data, loose=False):
    hits = []
    for off in range(0, len(data) - 11, 4):
        try: x, y, z = struct.unpack_from("<3f", data, off)
        except: continue
        if not all(valid_f(v) for v in (x,y,z)): continue
        if looks_world(x, y, z, loose): hits.append((off, "f32", x, y, z))
    for off in range(0, len(data) - 23, 8):
        try: x, y, z = struct.unpack_from("<3d", data, off)
        except: continue
        if not all(valid_f(v) for v in (x,y,z)): continue
        if looks_world(x, y, z, loose): hits.append((off, "f64", x, y, z))
    return hits


def deep_scan_actor(cr3, av, base, size):
    """Comprehensive actor scan — same as scan_vta.py approach."""
    raw = vm_mem.read_virt(cr3, av, 0x500)
    if raw is None:
        print("    UNREADABLE"); return

    # 1. Direct positions in actor body
    direct = scan_buf_positions(raw, loose=True)
    if direct:
        print(f"    Direct positions (loose):")
        for off, typ, x, y, z in direct[:3]:
            print(f"      @+{hex(off)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")

    # 2. Sub-pointers with module vtable → scan for positions
    seen = {}
    print(f"    Sub-pointers [module vtable]:")
    any_printed = False
    for poff in range(0x28, min(len(raw)-8, 0x4f0), 8):
        val = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(val) or in_mod(val, base, size): continue
        if val in seen: continue
        vt = vtbl_of(cr3, val, base, size)
        if vt is None: continue
        seen[val] = (poff, vt)
        sub = vm_mem.read_virt(cr3, val, 0x300)
        hits = scan_buf_positions(sub, loose=False) if sub else []
        tag = "  ← HAS POSITIONS" if hits else ""
        print(f"      +{hex(poff)} → {hex(val)} vtbl=+{hex(vt)}{tag}")
        any_printed = True
        for off, typ, x, y, z in hits[:2]:
            print(f"           @+{hex(off)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")
    if not any_printed:
        print(f"      (none)")

    # 3. Sub-pointers WITHOUT module vtable → only print if they have positions
    found_nomvt = False
    for poff in range(0x28, min(len(raw)-8, 0x4f0), 8):
        val = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(val) or in_mod(val, base, size): continue
        if val in seen: continue
        sub = vm_mem.read_virt(cr3, val, 0x200)
        if sub is None: continue
        hits = scan_buf_positions(sub, loose=False)
        if hits:
            if not found_nomvt:
                print(f"    Sub-pointers [no module vtable — HAS positions]:")
                found_nomvt = True
            seen[val] = (poff, None)
            print(f"      +{hex(poff)} → {hex(val)} (no mod vtbl)")
            for off, typ, x, y, z in hits[:2]:
                print(f"           @+{hex(off)} [{typ}]: ({x:.2f},{y:.2f},{z:.2f})")

    # 4. Read actor's InternalIndex (correct offset = +0x0C)
    idx = vm_mem.read_virt(cr3, av + 0x0C, 4)
    if idx:
        idx_val = struct.unpack("<i", idx)[0]
        print(f"    InternalIndex(+0x0C)={idx_val}")


def collect_by_vtbl(cr3, lv_va, base, size, target_vtbls):
    """Collect all actors matching target vtables from level's TArrays."""
    found = {}  # vtbl → set of VAs
    for off in range(0x90, 0x2800, 8):
        hdr = r16(cr3, lv_va + off)
        if hdr is None: continue
        dp  = struct.unpack_from("<Q", hdr, 0)[0]
        cnt = struct.unpack_from("<i", hdr, 8)[0]
        mx  = struct.unpack_from("<i", hdr, 12)[0]
        if not is_heap(dp) or in_mod(dp, base, size): continue
        if not (1 <= cnt <= 2000) or mx < cnt or mx > 4000: continue
        first = r8(cr3, dp)
        if not is_heap(first) or in_mod(first, base, size): continue
        fvt = vtbl_of(cr3, first, base, size)
        if fvt is None: continue
        for i in range(min(cnt, 300)):
            av = r8(cr3, dp + i * 8)
            if not is_heap(av) or in_mod(av, base, size): continue
            vt = vtbl_of(cr3, av, base, size)
            if vt in target_vtbls:
                if vt not in found: found[vt] = set()
                found[vt].add(av)
    return found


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
    pl = r8(cr3, gworld + 0x190)
    l2 = r8(cr3, gworld + 0x198)
    print(f"[+] GWorld={hex(gworld)}  PL={hex(pl) if pl else '?'}  L2={hex(l2) if l2 else '?'}\n")

    target_vtbls = set(TARGET_VTYPES.keys())

    # Gather: scan PL, L2, and all their ULevel sub-objects (one level deep)
    all_by_vtbl = {}
    scan_sources = [(pl, "PL"), (l2, "L2")]

    for lv_va, lbl in [(pl, "PL"), (l2, "L2")]:
        if not is_heap(lv_va): continue
        # collect directly
        direct = collect_by_vtbl(cr3, lv_va, base, size, target_vtbls | LEVEL_TYPES)
        # collect ULevel sub-objects
        sub_levels = []
        for vt in LEVEL_TYPES:
            sub_levels.extend(direct.get(vt, set()))
        # scan each sub-level for targets
        for sl_va in sub_levels:
            sub_found = collect_by_vtbl(cr3, sl_va, base, size, target_vtbls)
            for vt, vas in sub_found.items():
                if vt not in all_by_vtbl: all_by_vtbl[vt] = set()
                all_by_vtbl[vt].update(vas)
        # also add directly-found
        for vt in target_vtbls:
            if vt in direct:
                if vt not in all_by_vtbl: all_by_vtbl[vt] = set()
                all_by_vtbl[vt].update(direct[vt])

    print("=" * 55)
    print("[Summary] Actors found by vtable:")
    for vt, vas in sorted(all_by_vtbl.items(), key=lambda x: -len(x[1])):
        desc = TARGET_VTYPES.get(vt, "")
        print(f"  vtbl=+{hex(vt)}: {len(vas)} unique actors  [{desc}]")

    # Deep scan first 5 unique actors of each vtable type
    for vt, vas in sorted(all_by_vtbl.items(), key=lambda x: -len(x[1])):
        if not vas: continue
        desc = TARGET_VTYPES.get(vt, "")
        print(f"\n{'='*55}")
        print(f"[vtbl=+{hex(vt)}]  {desc}")
        for av in list(vas)[:5]:
            print(f"\n  Actor {hex(av)}")
            deep_scan_actor(cr3, av, base, size)

    print("\n[done]")


if __name__ == "__main__":
    main()
