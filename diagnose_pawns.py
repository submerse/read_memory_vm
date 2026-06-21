#!/usr/bin/env python3
"""
diagnose_pawns.py — one-shot deep investigation of all actor types found.

For vtbl=+0x13a35960 actors: what is at +0x258? Is it null?
For vtbl=+0x13a37d40 actors: raw float scan to find position chain.
Runs once, no loop.
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

VT_A = 0x13a35960
VT_B = 0x13a37d40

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

def is_valid_float(v):
    return not math.isnan(v) and not math.isinf(v)

def find_real_positions(data):
    """Find float triples that look like real 3D positions (z > 0, |x|>100, |y|>100)."""
    results = []
    for off in range(0, len(data) - 11, 4):
        try:
            fx, fy, fz = struct.unpack_from("<3f", data, off)
        except: continue
        if not all(is_valid_float(v) for v in [fx, fy, fz]): continue
        # Exclude known fake box dimensions
        if abs(fx - 100) < 5 and abs(fy - 500) < 5 and abs(fz - 1000) < 5: continue
        if abs(fx - 151) < 5 and abs(fy - 54) < 5 and abs(fz - 159) < 5: continue
        if abs(fz - 35529) < 50: continue
        if abs(fx) > 100 and abs(fy) > 100 and abs(fx) < 5e5 and abs(fy) < 5e5:
            if fz > 0 and fz < 80000:
                results.append((off, fx, fy, fz))
    return results

def scan_level_actors(cr3, level_va, base, size):
    raw = vm_mem.read_virt(cr3, level_va, 0x6000)
    if raw is None: return []
    actors = {}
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
            if vt not in (VT_A, VT_B): continue
            if av not in actors:
                actors[av] = vt
    return list(actors.items())


def investigate_vt_a(cr3, actor_va, base, size):
    """For vtbl=+0x13a35960: inspect +0x258 chain."""
    raw = vm_mem.read_virt(cr3, actor_va, 0x400)
    if raw is None:
        print(f"    UNREADABLE"); return

    comp_va = struct.unpack_from("<Q", raw, 0x258)[0] if len(raw) > 0x260 else None
    if comp_va is None:
        print(f"    [raw too short for +0x258]"); return

    if not is_heap(comp_va):
        print(f"    +0x258 = {hex(comp_va)} (NULL or non-heap)")
        # Show a few surrounding pointers to understand layout
        for try_off in range(0x240, min(len(raw), 0x2c0), 8):
            val = struct.unpack_from("<Q", raw, try_off)[0]
            if is_heap(val) and not in_module(val, base, size):
                vt2 = vtbl_of(cr3, val, base, size)
                if vt2:
                    print(f"    +{hex(try_off)} = {hex(val)} vtbl=+{hex(vt2)}")
        return

    comp_vt = vtbl_of(cr3, comp_va, base, size)
    print(f"    +0x258 → {hex(comp_va)} vtbl=+{hex(comp_vt) if comp_vt else '?'}")

    if comp_vt is None:
        print(f"    (component has non-module vtable)")
        return

    # Read component and show raw floats at key offsets
    comp_raw = vm_mem.read_virt(cr3, comp_va, 0x300)
    if comp_raw is None:
        print(f"    (component unreadable)"); return

    for trans_off in [0x100, 0x108, 0x110, 0x118, 0x120, 0x128, 0x130,
                      0x1c0, 0x1c8, 0x1d0, 0x1d8, 0x1e0]:
        if trans_off + 12 > len(comp_raw): break
        try:
            fx, fy, fz = struct.unpack_from("<3f", comp_raw, trans_off)
        except: continue
        if not all(is_valid_float(v) for v in [fx, fy, fz]): continue
        print(f"    comp+{hex(trans_off)} = ({fx:.1f}, {fy:.1f}, {fz:.1f})")


def investigate_vt_b(cr3, actor_va, base, size):
    """For vtbl=+0x13a37d40: broad scan for real positions."""
    # Raw scan of actor itself
    raw = vm_mem.read_virt(cr3, actor_va, 0x800)
    if raw is None:
        print(f"    UNREADABLE"); return

    pos = find_real_positions(raw)
    if pos:
        for off, fx, fy, fz in pos[:3]:
            print(f"    direct@+{hex(off)} = ({fx:.1f}, {fy:.1f}, {fz:.1f})")

    # Show all heap sub-pointers with vtables
    sub_found = 0
    for poff in range(0x28, min(len(raw) - 8, 0x400), 8):
        val = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(val) or in_module(val, base, size): continue
        vt2 = vtbl_of(cr3, val, base, size)
        if vt2 is None: continue
        sub_raw = vm_mem.read_virt(cr3, val, 0x400)
        if sub_raw is None: continue
        sub_pos = find_real_positions(sub_raw)
        if sub_pos:
            for off2, fx2, fy2, fz2 in sub_pos[:2]:
                print(f"    sub@+{hex(poff)}(vtbl=+{hex(vt2)})  "
                      f"+{hex(off2)} = ({fx2:.1f}, {fy2:.1f}, {fz2:.1f})")
            sub_found += 1
            if sub_found >= 3: break

    if not pos and sub_found == 0:
        # Show raw memory at key offsets for the first vtb_B actor only
        print(f"    (no real positions found)")
        print(f"    Raw bytes +0x100..+0x160:")
        if len(raw) > 0x160:
            chunk = raw[0x100:0x160]
            for r in range(0, len(chunk), 16):
                h = " ".join(f"{b:02x}" for b in chunk[r:r+16])
                print(f"      +{hex(0x100+r)}: {h}")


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

    pl = ru64(cr3, gworld + 0x190)
    l2 = ru64(cr3, gworld + 0x198)

    all_actors = []
    for lv, label in ((pl, "PL"), (l2, "L2")):
        if is_heap(lv) and not in_module(lv, base, size):
            found = scan_level_actors(cr3, lv, base, size)
            for av, vt in found:
                all_actors.append((label, av, vt))

    vt_a = [(lb, av, vt) for lb, av, vt in all_actors if vt == VT_A]
    vt_b = [(lb, av, vt) for lb, av, vt in all_actors if vt == VT_B]

    print(f"  vtbl=+0x{VT_A:x}: {len(vt_a)} actors")
    print(f"  vtbl=+0x{VT_B:x}: {len(vt_b)} actors\n")

    # ── vtbl=+0x13a35960: check +0x258 component for each ───────────────────
    print("=" * 70)
    print(f"  vtbl=+0x{VT_A:x} actors — component chain diagnosis")
    print("=" * 70)
    for lb, av, vt in vt_a:
        print(f"\n  [{lb}] {hex(av)}")
        investigate_vt_a(cr3, av, base, size)

    # ── vtbl=+0x13a37d40: position scan for first 5 ─────────────────────────
    print("\n" + "=" * 70)
    print(f"  vtbl=+0x{VT_B:x} actors — position scan (first 5)")
    print("=" * 70)
    for lb, av, vt in vt_b[:5]:
        print(f"\n  [{lb}] {hex(av)}")
        investigate_vt_b(cr3, av, base, size)

    print("\n[done]")


if __name__ == "__main__":
    main()
