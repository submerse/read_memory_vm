#!/usr/bin/env python3
"""
scan_gworld_levels.py — scan GWorld[0x140..0x500] for the Levels TArray.

UWorld has:
  ULevel* PersistentLevel     (at +0x190, confirmed)
  TArray<ULevel*> Levels      (at UNKNOWN offset) — all currently loaded levels
  TArray<ULevelStreaming*> ... (at UNKNOWN offset)

We scan GWorld at every 8-byte offset looking for TArrays whose elements
are ULevel* objects (vtbl=+0x13708260 or +0x13709280).  When found, we
iterate ALL levels in that TArray and report:
  - vtable distribution per level
  - any vtbl=+0x13544a30 (player pawn candidate) actors
  - any other non-boring vtable types

Safe: reads are targeted (16 bytes per TArray header, 8 bytes per element).
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME  = 'FortniteClient-Win64'
GWORLD_OFF   = 0x16c79c18

VT_LEVEL     = 0x13708260
VT_LEVEL2    = 0x13709280
LEVEL_TYPES  = {VT_LEVEL, VT_LEVEL2}

VT_PAWN      = 0x13544a30   # player pawn candidate
VT_A         = 0x13a35960
VT_B         = 0x13a37d40
BORING_VT    = {VT_A, VT_B, VT_LEVEL, VT_LEVEL2}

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


def scan_level_vtypes(cr3, lv_va, base, size, max_actors=300):
    """Quickly scan a ULevel's actor TArrays and return vtable count dict."""
    counts = {}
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
        if vtbl_of(cr3, first, base, size) is None: continue
        for i in range(min(cnt, max_actors)):
            av = r8(cr3, dp + i * 8)
            if not is_heap(av) or in_mod(av, base, size): continue
            vt = vtbl_of(cr3, av, base, size)
            if vt: counts[vt] = counts.get(vt, 0) + 1
    return counts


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
    known_levels = {pl, l2}

    # ── 1. Scan GWorld[0x140..0x500] for TArrays with ULevel elements ────────
    print("[1] Scanning GWorld[0x140..0x500] for TArrays with ULevel elements:")
    found_arrays = []

    for off in range(0x140, 0x500, 8):
        hdr = r16(cr3, gworld + off)
        if hdr is None: continue
        dp  = struct.unpack_from("<Q", hdr, 0)[0]
        cnt = struct.unpack_from("<i", hdr, 8)[0]
        mx  = struct.unpack_from("<i", hdr, 12)[0]
        if not is_heap(dp) or in_mod(dp, base, size): continue
        if not (2 <= cnt <= 300) or mx < cnt or mx > 600: continue

        # Check first element vtable
        first = r8(cr3, dp)
        if not is_heap(first) or in_mod(first, base, size): continue
        fvt = vtbl_of(cr3, first, base, size)
        if fvt not in LEVEL_TYPES: continue

        # Check a few more elements
        level_count = 0
        lv_vas = []
        for i in range(min(cnt, 32)):
            av = r8(cr3, dp + i * 8)
            if not is_heap(av) or in_mod(av, base, size): continue
            vt = vtbl_of(cr3, av, base, size)
            if vt in LEVEL_TYPES:
                level_count += 1
                lv_vas.append(av)

        if level_count < 2: continue

        print(f"  GWorld+{hex(off)}: TArray dp={hex(dp)} count={cnt} "
              f"({level_count} ULevel-type in first 32)")
        found_arrays.append((off, dp, cnt, lv_vas))

    if not found_arrays:
        print("  (none found — GWorld layout may differ)")

    # ── 2. For each found TArray, scan ALL levels in it ───────────────────────
    print()
    for arr_off, dp, cnt, _ in found_arrays:
        print(f"{'='*55}")
        print(f"[TArray @ GWorld+{hex(arr_off)}]  {cnt} levels total")

        all_levels = []
        for i in range(min(cnt, 300)):
            av = r8(cr3, dp + i * 8)
            if not is_heap(av) or in_mod(av, base, size): continue
            vt = vtbl_of(cr3, av, base, size)
            if vt in LEVEL_TYPES:
                all_levels.append(av)

        print(f"  {len(all_levels)} ULevel-type levels found\n")

        for li, lv_va in enumerate(all_levels):
            lv_vt = vtbl_of(cr3, lv_va, base, size)
            is_known = lv_va in known_levels
            known_tag = " (PL)" if lv_va == pl else (" (L2)" if lv_va == l2 else "")
            counts = scan_level_vtypes(cr3, lv_va, base, size)
            if not counts: continue

            # Only print if there's something interesting
            interesting = {vt: n for vt, n in counts.items() if vt not in BORING_VT}

            if VT_PAWN in counts:
                print(f"  *** [{li:3d}] {hex(lv_va)}{known_tag}  PAWN×{counts[VT_PAWN]} ***")
                for vt, n in sorted(counts.items(), key=lambda x: -x[1])[:5]:
                    print(f"        vtbl=+{hex(vt)}: {n}")
            elif interesting:
                print(f"  [{li:3d}] {hex(lv_va)}{known_tag}  "
                      + "  ".join(f"vtbl=+{hex(vt)}×{n}" for vt, n in interesting.items()))
            else:
                top = sorted(counts.items(), key=lambda x: -x[1])[:3]
                print(f"  [{li:3d}] {hex(lv_va)}{known_tag}  "
                      + "  ".join(f"vtbl=+{hex(vt)}×{n}" for vt, n in top))

    # ── 3. Direct GWorld sub-objects with ULevel vtable (single pointers) ─────
    print(f"\n{'='*55}")
    print("[3] All heap ULevel* pointers in GWorld[0x140..0x500] (single ptrs):")
    for off in range(0x140, 0x500, 8):
        val = r8(cr3, gworld + off)
        if not is_heap(val) or in_mod(val, base, size): continue
        vt = vtbl_of(cr3, val, base, size)
        if vt not in LEVEL_TYPES: continue
        tag = " (PL)" if val == pl else (" (L2)" if val == l2 else "")
        print(f"  GWorld+{hex(off)} = {hex(val)} vtbl=+{hex(vt)}{tag}")

    print("\n[done]")


if __name__ == "__main__":
    main()
