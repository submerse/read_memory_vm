#!/usr/bin/env python3
"""
scan_sublevels.py — iterate ULevel objects stored inside PL/L2, find player pawns.

PL's TArrays contain 24 vtbl=+0x13708260 (ULevel) objects — these are loaded streaming
cells.  Each has its own Actors TArray.  That's where the 35+ missing player pawns are.

Also checks vtbl=+0x13709280 objects (new type, close to ULevel = likely streaming cell).

Safe: every read is <=16 bytes.
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

VT_LEVEL    = 0x13708260   # ULevel (confirmed)
VT_LEVEL2   = 0x13709280   # ULevel subclass (new, 9 instances)
VT_A        = 0x13a35960   # player pawn candidate
VT_B        = 0x13a37d40   # world partition cell (confirmed non-player)

LEVEL_TYPES = {VT_LEVEL, VT_LEVEL2}

# known component vtable → translation offset
COMP_POS = {
    0x134cbac0: 0x118,
    0x136f8a00: 0x104,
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
    return not math.isnan(v) and not math.isinf(v)

def try_pos(cr3, av, base, size):
    """Try all known component offsets (0x240..0x2d0) for actor position."""
    for co in range(0x240, 0x2d0, 8):
        cv = r8(cr3, av + co)
        if not is_heap(cv) or in_mod(cv, base, size): continue
        vt = vtbl_of(cr3, cv, base, size)
        trans_off = COMP_POS.get(vt) if vt else None
        if trans_off is None: continue
        raw = vm_mem.read_virt(cr3, cv + trans_off, 12)
        if raw is None: continue
        try:
            x, y, z = struct.unpack("<3f", raw)
        except: continue
        if not all(valid_f(v) for v in (x, y, z)): continue
        if abs(x) > 50 and abs(y) > 50 and abs(x) < 5e5 and abs(y) < 5e5 and -5000 < z < 100000:
            return (co, vt, x, y, z)
    return None


def collect_level_objects(cr3, level_va, base, size):
    """
    Scan TArrays in level_va[0x90..0x2800] for ULevel/ULevel2/VT_A/VT_B objects.
    Returns: { vtable: [list of VAs] }
    """
    found = {}
    for off in range(0x90, 0x2800, 8):
        hdr = r16(cr3, level_va + off)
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
            if vt is None: continue
            if vt not in found:
                found[vt] = []
            if av not in found[vt]:
                found[vt].append(av)

    return found


def scan_level_for_players(cr3, lv_va, base, size, indent="  "):
    """Read actors from a sub-level's TArrays, report VT_A positions."""
    objs = collect_level_objects(cr3, lv_va, base, size)
    if not objs:
        print(f"{indent}(empty or unreadable)")
        return 0

    # Show vtable distribution
    for vt, vas in sorted(objs.items(), key=lambda x: -len(x[1]))[:5]:
        tag = ""
        if vt == VT_A:     tag = " ← VT_A !!!"
        elif vt in LEVEL_TYPES: tag = " ← ULevel"
        elif vt == VT_B:   tag = " (cell)"
        print(f"{indent}vtbl=+{hex(vt)}: {len(vas)}{tag}")

    # Report VT_A positions
    vta_list = objs.get(VT_A, [])
    for av in vta_list:
        pos = try_pos(cr3, av, base, size)
        if pos:
            co, cvt, x, y, z = pos
            print(f"{indent}  VT_A {hex(av)}: sub+{hex(co)} vtbl=+{hex(cvt)} → ({x:.1f},{y:.1f},{z:.1f})")
        else:
            print(f"{indent}  VT_A {hex(av)}: no pos via known chain")
    return len(vta_list)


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
    print(f"[+] GWorld = {hex(gworld)}")

    pl = r8(cr3, gworld + 0x190)
    l2 = r8(cr3, gworld + 0x198)
    print(f"[+] PL={hex(pl) if pl else '?'}  L2={hex(l2) if l2 else '?'}\n")

    total_vta = 0

    for lv_va, label in [(pl, "PL"), (l2, "L2")]:
        if not is_heap(lv_va):
            continue
        print(f"{'='*55}")
        print(f"[{label}] {hex(lv_va)}")

        # First pass: collect all objects in this level
        objs = collect_level_objects(cr3, lv_va, base, size)
        if not objs:
            print("  (empty)"); continue

        # Show top-level distribution
        print("  Top vtable types:")
        for vt, vas in sorted(objs.items(), key=lambda x: -len(x[1]))[:6]:
            tag = ""
            if vt == VT_A:       tag = " ← VT_A"
            elif vt in LEVEL_TYPES: tag = " ← ULevel/subclass"
            elif vt == VT_B:     tag = " (cell)"
            print(f"    vtbl=+{hex(vt)}: {len(vas)}{tag}")

        # Report top-level VT_A actors
        for av in objs.get(VT_A, []):
            pos = try_pos(cr3, av, base, size)
            if pos:
                co, cvt, x, y, z = pos
                print(f"    VT_A {hex(av)}: sub+{hex(co)} → ({x:.1f},{y:.1f},{z:.1f})")
                total_vta += 1
            else:
                print(f"    VT_A {hex(av)}: no pos via known chain")

        # Second pass: treat ULevel/ULevel2 objects as sub-levels and scan them
        sub_levels = []
        for vt in LEVEL_TYPES:
            sub_levels.extend(objs.get(vt, []))
        sub_levels = list(set(sub_levels))

        if sub_levels:
            print(f"\n  Scanning {len(sub_levels)} ULevel sub-objects inside {label}:")
            for i, sl_va in enumerate(sub_levels):
                sl_vt = vtbl_of(cr3, sl_va, base, size)
                print(f"\n    [{i}] sub-level {hex(sl_va)} vtbl=+{hex(sl_vt) if sl_vt else '?'}")
                n = scan_level_for_players(cr3, sl_va, base, size, indent="      ")
                total_vta += n

        print()

    print(f"\n[+] Total VT_A actors with known-chain position: {total_vta}")
    print("[done]")


if __name__ == "__main__":
    main()
