#!/usr/bin/env python3
"""
scan_streaming.py — scan UWorld.StreamingLevels for player pawns.

GWorld+0x140 = TArray<ULevelStreaming*> (Count=4 confirmed).
We've never successfully read LoadedLevel from any streaming cell.

Strategy:
  1. Read the 4 ULevelStreaming pointers
  2. For each, scan its full body (0..0x800) for sub-ptrs with vtbl=+0x13708260 (ULevel)
  3. For each ULevel found, scan ALL TArrays for actors
  4. Report vtable type distribution + any VT_A actors with positions
  5. Also widen GWorld scan to 0x8000 to find GameState

Position chain that works:
  VT_A (vtbl=+0x13a35960) → +0x258 → vtbl=+0x134cbac0 → +0x118 = FVector (f32)
  VT_A (vtbl=+0x13a35960) → +0x258 → vtbl=+0x136f8a00 → +0x104 = FVector (f32)
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

VT_LEVEL    = 0x13708260
VT_A        = 0x13a35960

# confirmed component → position offsets
COMP_POS = {
    0x134cbac0: 0x118,
    0x136f8a00: 0x104,
}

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
    return not math.isnan(v) and not math.isinf(v) and abs(v) < 1e9

def looks_world(x, y, z):
    return abs(x) > 50 and abs(y) > 50 and abs(x) < 5e5 and abs(y) < 5e5 and -5000 < z < 100000

def read_pos(cr3, va):
    r = vm_mem.read_virt(cr3, va, 12)
    if r is None: return None
    try:
        x, y, z = struct.unpack("<3f", r)
    except: return None
    if not all(valid_f(v) for v in (x, y, z)): return None
    return (x, y, z)

def get_actor_pos(cr3, av, base, size):
    """Try all known component offsets for this actor."""
    raw = vm_mem.read_virt(cr3, av, 0x300)
    if raw is None: return None
    for comp_off in range(0x240, 0x300, 8):
        if comp_off + 8 > len(raw): break
        cv = struct.unpack_from("<Q", raw, comp_off)[0]
        if not is_heap(cv) or in_module(cv, base, size): continue
        vt = vtbl_of(cr3, cv, base, size)
        if vt is None: continue
        trans_off = COMP_POS.get(vt)
        if trans_off is not None:
            pos = read_pos(cr3, cv + trans_off)
            if pos and looks_world(*pos):
                return (comp_off, vt, *pos)
    return None

def scan_level_actors(cr3, level_va, base, size, label=""):
    """
    Given a ULevel VA, scan all TArrays in [0x00..0x6000] for actors.
    Report vtable distribution and VT_A positions.
    """
    print(f"\n  [Level {label}] VA={hex(level_va)}")
    raw = vm_mem.read_virt(cr3, level_va, 0x6000)
    if raw is None:
        print("    UNREADABLE"); return

    vtbl_counts = {}
    vta_actors  = []
    tarr_count  = 0

    for off in range(0, len(raw) - 16, 8):
        dp  = struct.unpack_from("<Q", raw, off)[0]
        cnt = struct.unpack_from("<i", raw, off + 8)[0]
        mx  = struct.unpack_from("<i", raw, off + 12)[0]
        if not is_heap(dp) or in_module(dp, base, size): continue
        if not (1 <= cnt <= 2000) or mx < cnt or mx > 4000: continue

        # Quick check: first element must be a heap ptr with module vtable
        first = ru64(cr3, dp)
        if not is_heap(first) or in_module(first, base, size): continue
        fvt = vtbl_of(cr3, first, base, size)
        if fvt is None: continue

        tarr_count += 1
        for i in range(min(cnt, 500)):
            av = ru64(cr3, dp + i * 8)
            if not is_heap(av) or in_module(av, base, size): continue
            vt = vtbl_of(cr3, av, base, size)
            if vt is None: continue
            vtbl_counts[vt] = vtbl_counts.get(vt, 0) + 1
            if vt == VT_A:
                if av not in [a for a, *_ in vta_actors]:
                    vta_actors.append((av, off))

    print(f"    TArrays scanned: {tarr_count}")
    if vtbl_counts:
        top = sorted(vtbl_counts.items(), key=lambda x: -x[1])[:8]
        for vt, n in top:
            tag = "  ← VT_A" if vt == VT_A else ("  ← ULevel" if vt == VT_LEVEL else "")
            print(f"    vtbl=+{hex(vt)}: {n} actors{tag}")

    for av, tarr_off in vta_actors:
        pos = get_actor_pos(cr3, av, base, size)
        if pos:
            co, cvt, x, y, z = pos
            print(f"    VT_A {hex(av)} @TArr+{hex(tarr_off)}: "
                  f"sub+{hex(co)} vtbl=+{hex(cvt)} → ({x:.1f},{y:.1f},{z:.1f})")
        else:
            print(f"    VT_A {hex(av)} @TArr+{hex(tarr_off)}: (no position via known chain)")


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
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}  size={hex(size)}\n")

    gworld = ru64(cr3, base + GWORLD_OFF)
    if not is_heap(gworld): sys.exit("GWorld invalid")
    print(f"[+] GWorld = {hex(gworld)}")

    # ── 1. PL and L2 (already known, quick recap) ────────────────────────────
    pl = ru64(cr3, gworld + 0x190)
    l2 = ru64(cr3, gworld + 0x198)
    print(f"[+] PL={hex(pl) if pl else '?'}  L2={hex(l2) if l2 else '?'}")

    if is_heap(pl): scan_level_actors(cr3, pl, base, size, "PL")
    if is_heap(l2) and l2 != pl: scan_level_actors(cr3, l2, base, size, "L2")

    # ── 2. StreamingLevels TArray at GWorld+0x140 ────────────────────────────
    print(f"\n{'='*60}")
    print("[2] Reading StreamingLevels TArray at GWorld+0x140")
    sl_raw = vm_mem.read_virt(cr3, gworld + 0x140, 16)
    if sl_raw:
        sl_dp  = struct.unpack_from("<Q", sl_raw, 0)[0]
        sl_cnt = struct.unpack_from("<i", sl_raw, 8)[0]
        sl_mx  = struct.unpack_from("<i", sl_raw, 12)[0]
        print(f"  dp={hex(sl_dp)}  cnt={sl_cnt}  max={sl_mx}")

        if is_heap(sl_dp) and 1 <= sl_cnt <= 200:
            for si in range(min(sl_cnt, 20)):
                lsva = ru64(cr3, sl_dp + si * 8)
                if not is_heap(lsva):
                    print(f"  [sl{si}] non-heap {hex(lsva) if lsva else 0}"); continue
                lsvt = vtbl_of(cr3, lsva, base, size)
                print(f"\n  [sl{si}] ULevelStreaming {hex(lsva)} vtbl=+{hex(lsvt) if lsvt else '?'}")

                # Search for LoadedLevel (ULevel) inside ULevelStreaming
                ls_raw = vm_mem.read_virt(cr3, lsva, 0x500)
                if ls_raw is None: continue

                for lo in range(0x50, len(ls_raw) - 8, 8):
                    lv_ptr = struct.unpack_from("<Q", ls_raw, lo)[0]
                    if not is_heap(lv_ptr) or in_module(lv_ptr, base, size): continue
                    lvt = vtbl_of(cr3, lv_ptr, base, size)
                    if lvt != VT_LEVEL: continue
                    print(f"    → LoadedLevel at ULevelStreaming+{hex(lo)}: {hex(lv_ptr)}")
                    scan_level_actors(cr3, lv_ptr, base, size, f"sl{si}_loaded")
                    break
                else:
                    # No LoadedLevel found — show what's there
                    print(f"    (no LoadedLevel vtbl=+{hex(VT_LEVEL)} found)")
                    # Show what non-null heap ptrs exist
                    shown = 0
                    for lo in range(0x50, len(ls_raw) - 8, 8):
                        lv_ptr = struct.unpack_from("<Q", ls_raw, lo)[0]
                        if not is_heap(lv_ptr) or in_module(lv_ptr, base, size): continue
                        lvt = vtbl_of(cr3, lv_ptr, base, size)
                        if lvt is None: continue
                        print(f"      +{hex(lo)} → {hex(lv_ptr)} vtbl=+{hex(lvt)}")
                        shown += 1
                        if shown >= 6: break

    # ── 3. GWorld wide scan for GameState (offsets 0x800..0x8000) ────────────
    print(f"\n{'='*60}")
    print("[3] GWorld scan 0x800..0x4000 for new sub-objects with vtables")
    gw_ext = vm_mem.read_virt(cr3, gworld + 0x800, 0x3800)
    if gw_ext:
        seen = set()
        for off in range(0, len(gw_ext) - 8, 8):
            val = struct.unpack_from("<Q", gw_ext, off)[0]
            if not is_heap(val) or in_module(val, base, size): continue
            if val in seen: continue
            vt = vtbl_of(cr3, val, base, size)
            if vt is None: continue
            seen.add(val)

            # Look for TArrays inside this sub-object with 5-200 elements
            sub = vm_mem.read_virt(cr3, val, 0x500)
            if sub is None: continue
            has_array = False
            for so in range(0x28, len(sub) - 16, 8):
                dp  = struct.unpack_from("<Q", sub, so)[0]
                cnt = struct.unpack_from("<i", sub, so + 8)[0]
                mx  = struct.unpack_from("<i", sub, so + 12)[0]
                if not is_heap(dp) or in_module(dp, base, size): continue
                if not (5 <= cnt <= 200) or mx < cnt or mx > 400: continue
                first = ru64(cr3, dp)
                if not is_heap(first) or in_module(first, base, size): continue
                fvt = vtbl_of(cr3, first, base, size)
                if fvt is None: continue
                print(f"  GWorld+{hex(0x800+off)}: {hex(val)} vtbl=+{hex(vt)}")
                print(f"    +{hex(so)}: TArray Count={cnt}  first vtbl=+{hex(fvt)}")
                has_array = True
                break
            # Also show all vtable sub-objects even without arrays
            if not has_array and vt not in (0x13708260, VT_A):
                print(f"  GWorld+{hex(0x800+off)}: {hex(val)} vtbl=+{hex(vt)}")

    print("\n[done]")

if __name__ == "__main__":
    main()
