#!/usr/bin/env python3
"""
try_gamestate.py — find real player positions via GWorld → GameState → PlayerArray.

In Fortnite shipping build, TObjectPtr<T> == T* (raw pointer).  No GObjects needed.

Strategy:
  1. Scan GWorld[0x100..0x800] for heap pointers with vtables
  2. For each candidate, look for a TArray at various offsets containing heap ptrs
  3. Walk TArray elements → look for APlayerState-like objects (have Pawn pointer)
  4. Follow Pawn → component → world position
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

def read_f3(cr3, va):
    r = vm_mem.read_virt(cr3, va, 12)
    if r is None: return None
    try:
        x, y, z = struct.unpack("<3f", r)
    except: return None
    if any(math.isnan(v) or math.isinf(v) for v in (x, y, z)): return None
    return (x, y, z)

def looks_world(x, y, z):
    return (abs(x) > 200 and abs(y) > 200 and
            abs(x) < 4e5 and abs(y) < 4e5 and
            z > -5000 and z < 80000)

def dump_positions(cr3, obj_va, base, size, label=""):
    """Scan object for float triples that look like world coords."""
    raw = vm_mem.read_virt(cr3, obj_va, 0x400)
    if raw is None: return []
    found = []
    for off in range(0, len(raw) - 11, 4):
        try:
            x, y, z = struct.unpack_from("<3f", raw, off)
        except: continue
        if any(math.isnan(v) or math.isinf(v) for v in (x, y, z)): continue
        if looks_world(x, y, z):
            found.append((off, x, y, z))
    return found

COMP_OFFSETS  = [0x258, 0x250, 0x260, 0x240, 0x248, 0x268, 0x270, 0x280, 0x290,
                 0x2a0, 0x2b0, 0x2c0, 0x2d0, 0x2e0, 0x2f0, 0x300, 0x310, 0x320]
TRANS_OFFSETS = [0x118, 0x110, 0x120, 0x108, 0x128, 0x130, 0x138, 0x140]

def find_component_pos(cr3, pawn_va, base, size):
    """Try targeted component offsets to find world position."""
    for comp_off in COMP_OFFSETS:
        comp_va = ru64(cr3, pawn_va + comp_off)
        if not is_heap(comp_va) or in_module(comp_va, base, size): continue
        vt = vtbl_of(cr3, comp_va, base, size)
        if vt is None: continue
        for trans_off in TRANS_OFFSETS:
            pos = read_f3(cr3, comp_va + trans_off)
            if pos and looks_world(*pos) and abs(pos[2]) > 10:
                return (comp_off, trans_off, vt, *pos)
    return None


def try_as_gamestate(cr3, gs_va, base, size, gs_vt):
    """
    Try to treat gs_va as AGameStateBase.
    AGameStateBase has TArray<TObjectPtr<APlayerState>> PlayerArray.
    In UE5 the TArray is at various offsets — scan for it.
    """
    raw = vm_mem.read_virt(cr3, gs_va, 0x800)
    if raw is None: return

    print(f"\n    Trying as GameState: {hex(gs_va)} vtbl=+{hex(gs_vt)}")

    # Look for TArray containing many (10-200) heap pointers with vtables
    for off in range(0x28, len(raw) - 16, 8):
        dp  = struct.unpack_from("<Q", raw, off)[0]
        cnt = struct.unpack_from("<i", raw, off + 8)[0]
        mx  = struct.unpack_from("<i", raw, off + 12)[0]
        if not is_heap(dp) or in_module(dp, base, size): continue
        if not (2 <= cnt <= 200) or mx < cnt or mx > 400: continue

        # Check first few elements for vtable presence
        ok = 0
        for i in range(min(cnt, 5)):
            ev = ru64(cr3, dp + i * 8)
            vt = vtbl_of(cr3, ev, base, size) if ev else None
            if vt: ok += 1
        if ok < 2: continue

        print(f"      +{hex(off)}: TArray Count={cnt}")

        # Walk elements: treat each as APlayerState
        for i in range(min(cnt, 20)):
            ev = ru64(cr3, dp + i * 8)
            if not ev or not is_heap(ev): continue
            ev_vt = vtbl_of(cr3, ev, base, size)
            if ev_vt is None: continue

            # APlayerState has PawnPrivate pointer somewhere around +0x288..+0x320
            ev_raw = vm_mem.read_virt(cr3, ev, 0x500)
            if ev_raw is None: continue

            for pawn_off in range(0x250, min(len(ev_raw)-8, 0x450), 8):
                pawn_va = struct.unpack_from("<Q", ev_raw, pawn_off)[0]
                if not is_heap(pawn_va) or in_module(pawn_va, base, size): continue
                pawn_vt = vtbl_of(cr3, pawn_va, base, size)
                if pawn_vt is None: continue

                pos = find_component_pos(cr3, pawn_va, base, size)
                if pos:
                    poff, foff, cvt, x, y, z = pos
                    print(f"        elem[{i}] {hex(ev_va if False else ev)}  vtbl=+{hex(ev_vt)}")
                    print(f"          +{hex(pawn_off)} → pawn {hex(pawn_va)} vtbl=+{hex(pawn_vt)}")
                    print(f"          pos: sub@+{hex(poff)}+{hex(foff)}  ({x:.1f},{y:.1f},{z:.1f})")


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
    print(f"[+] GWorld = {hex(gworld)}")

    # ── Part 1: scan GWorld for all sub-objects with vtables ────────────────
    gw_raw = vm_mem.read_virt(cr3, gworld, 0x800)
    if gw_raw is None: sys.exit(1)

    print("\n[1] GWorld heap sub-objects with vtables (offsets 0x100..0x800):\n")
    candidates = []
    seen = set()
    for off in range(0x100, len(gw_raw) - 8, 8):
        val = struct.unpack_from("<Q", gw_raw, off)[0]
        if not is_heap(val) or in_module(val, base, size): continue
        if val in seen: continue
        vt = vtbl_of(cr3, val, base, size)
        if vt is None: continue
        seen.add(val)
        print(f"  GWorld+{hex(off)} = {hex(val)}  vtbl=+{hex(vt)}")
        candidates.append((off, val, vt))

    # ── Part 2: scan for TArrays in GWorld that look like PlayerArray ───────
    print("\n[2] TArrays in GWorld[0x100..0x800] with 2-200 heap elements:\n")
    for off in range(0x100, len(gw_raw) - 16, 8):
        dp  = struct.unpack_from("<Q", gw_raw, off)[0]
        cnt = struct.unpack_from("<i", gw_raw, off + 8)[0]
        mx  = struct.unpack_from("<i", gw_raw, off + 12)[0]
        if not is_heap(dp) or in_module(dp, base, size): continue
        if not (2 <= cnt <= 200) or mx < cnt or mx > 400: continue
        ok = 0
        vts = set()
        for i in range(min(cnt, 8)):
            ev = ru64(cr3, dp + i * 8)
            vt = vtbl_of(cr3, ev, base, size) if ev and is_heap(ev) else None
            if vt:
                ok += 1
                vts.add(hex(vt))
        if ok < 2: continue
        print(f"  GWorld+{hex(off)}: TArray dp={hex(dp)} Count={cnt}  vtbls={list(vts)[:4]}")

    # ── Part 3: treat each candidate as GameState ────────────────────────────
    print("\n[3] Trying each GWorld sub-object as GameState:\n")
    for off, val, vt in candidates:
        try_as_gamestate(cr3, val, base, size, vt)

    print("\n[done]")


if __name__ == "__main__":
    main()
