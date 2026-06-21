#!/usr/bin/env python3
"""
scan3deep.py — 3-level deep scan for player pawns.

Our 2-level scan (PL/L2 → sub-levels) misses:
  PL[3]  → 56 deeper sub-levels (not scanned)
  PL[16] → 47 deeper sub-levels (not scanned)
  PL[18] → 47 deeper sub-levels (not scanned)
  L2[1]  → 66 ULevel sub-objects (not scanned)
  L2[9]  → 81 ULevel sub-objects (not scanned)
  L2[11] → 59 ULevel sub-objects (not scanned)
  L2[15] → 90 ULevel sub-objects (not scanned)

This script scans 3 levels deep: PL/L2 → sub-levels → sub-sub-levels → actors.
For any level that has VT_PAWN (vtbl=+0x13544a30), it prints immediately.
Also reports ALL non-boring vtypes at every level.

Safe: ≤16 byte reads only.
"""

import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

VT_LEVEL    = 0x13708260
VT_LEVEL2   = 0x13709280
LEVEL_TYPES = {VT_LEVEL, VT_LEVEL2}

VT_PAWN     = 0x13544a30   # player pawn candidate
VT_A        = 0x13a35960
VT_B        = 0x13a37d40
BORING      = {VT_A, VT_B, VT_LEVEL, VT_LEVEL2}

NAMES = {
    VT_LEVEL:  "ULevel",
    VT_LEVEL2: "ULevel2",
    VT_PAWN:   "**PAWN**",
    VT_A:      "VT_A",
    VT_B:      "VT_B",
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


def scan_level(cr3, lv_va, base, size):
    """
    Scan level TArrays. Returns (counts, sub_levels).
    counts      = {vtbl: count}
    sub_levels  = list of ULevel* VAs found in any TArray
    """
    counts = {}
    sub_levels = []
    seen_subs = set()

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
        for i in range(min(cnt, 300)):
            av = r8(cr3, dp + i * 8)
            if not is_heap(av) or in_mod(av, base, size): continue
            vt = vtbl_of(cr3, av, base, size)
            if vt is None: continue
            counts[vt] = counts.get(vt, 0) + 1
            if vt in LEVEL_TYPES and av not in seen_subs:
                sub_levels.append(av)
                seen_subs.add(av)
    return counts, sub_levels


def fmt(counts, n=5):
    items = sorted(counts.items(), key=lambda x: -x[1])[:n]
    parts = []
    for vt, c in items:
        name = NAMES.get(vt, f"+{hex(vt)}")
        parts.append(f"{name}×{c}")
    return "  ".join(parts) if parts else "(empty)"


def interesting(counts):
    return any(vt not in BORING for vt in counts)


def main():
    t_start = time.time()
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

    pawn_found = []
    all_vtypes_seen = {}  # vtbl → count (cumulative across all levels)
    levels_scanned = 0

    for lv0_va, lv0_label in [(pl, "PL"), (l2, "L2")]:
        if not is_heap(lv0_va): continue
        print(f"{'='*60}")
        print(f"[Level-0] {lv0_label} = {hex(lv0_va)}")

        counts0, subs1 = scan_level(cr3, lv0_va, base, size)
        levels_scanned += 1
        for vt, n in counts0.items():
            all_vtypes_seen[vt] = all_vtypes_seen.get(vt, 0) + n
        if VT_PAWN in counts0:
            print(f"  *** PAWN×{counts0[VT_PAWN]} FOUND DIRECTLY IN {lv0_label} ***")
            pawn_found.append((lv0_label, lv0_va, counts0[VT_PAWN]))
        print(f"  {fmt(counts0)}  →  {len(subs1)} sub-levels")

        # ── Level 1 ────────────────────────────────────────────────────────────
        for i1, lv1_va in enumerate(subs1):
            counts1, subs2 = scan_level(cr3, lv1_va, base, size)
            levels_scanned += 1
            for vt, n in counts1.items():
                all_vtypes_seen[vt] = all_vtypes_seen.get(vt, 0) + n

            if VT_PAWN in counts1:
                print(f"\n  [{i1:2d}] *** PAWN×{counts1[VT_PAWN]} in L1 {hex(lv1_va)} ***")
                print(f"       {fmt(counts1)}")
                pawn_found.append((f"{lv0_label}[{i1}]", lv1_va, counts1[VT_PAWN]))

            # ── Level 2 ─────────────────────────────────────────────────────────
            has_interesting_l2 = False
            l2_pawn_total = 0
            l2_interesting_lines = []

            for i2, lv2_va in enumerate(subs2):
                counts2, subs3 = scan_level(cr3, lv2_va, base, size)
                levels_scanned += 1
                for vt, n in counts2.items():
                    all_vtypes_seen[vt] = all_vtypes_seen.get(vt, 0) + n

                pawn_n = counts2.get(VT_PAWN, 0)
                if pawn_n:
                    l2_pawn_total += pawn_n
                    has_interesting_l2 = True
                    pawn_found.append((f"{lv0_label}[{i1}][{i2}]", lv2_va, pawn_n))
                    l2_interesting_lines.append(
                        f"    [{i2:2d}] *** PAWN×{pawn_n} ***  {hex(lv2_va)}  {fmt(counts2)}")

                elif interesting(counts2):
                    has_interesting_l2 = True
                    extra = {vt: n for vt, n in counts2.items() if vt not in BORING}
                    l2_interesting_lines.append(
                        f"    [{i2:2d}] {hex(lv2_va)}  {fmt(counts2, 4)}")

                # ── Level 3 (just count) ───────────────────────────────────────
                if subs3:
                    for i3, lv3_va in enumerate(subs3):
                        counts3, _ = scan_level(cr3, lv3_va, base, size)
                        levels_scanned += 1
                        for vt, n in counts3.items():
                            all_vtypes_seen[vt] = all_vtypes_seen.get(vt, 0) + n
                        pawn3 = counts3.get(VT_PAWN, 0)
                        if pawn3:
                            pawn_found.append((f"{lv0_label}[{i1}][{i2}][{i3}]", lv3_va, pawn3))
                            print(f"\n  [{i1}][{i2}][{i3}] *** PAWN×{pawn3} at L3 {hex(lv3_va)} ***")
                            print(f"       {fmt(counts3)}")

            # Print Level-1 summary
            if has_interesting_l2 or VT_PAWN in counts1:
                print(f"\n  [{i1:2d}] {hex(lv1_va)}  {fmt(counts1)}  → {len(subs2)} sub-levels")
                for line in l2_interesting_lines:
                    print(line)
            elif subs2:
                # Boring level-1 but has sub-levels — just print count
                print(f"  [{i1:2d}] {hex(lv1_va)}  {fmt(counts1, 3)}  → {len(subs2)} sub-levels")
            else:
                # Boring and no sub-levels — suppress unless interesting
                if interesting(counts1):
                    print(f"  [{i1:2d}] {hex(lv1_va)}  {fmt(counts1)}")

    elapsed = time.time() - t_start
    print(f"\n{'='*60}")
    print(f"[+] Levels scanned: {levels_scanned}  ({elapsed:.1f}s)")

    # Show ALL unique vtypes seen across the entire 3-level tree
    print(f"\n[+] ALL vtable types seen (cumulative across all levels):")
    for vt, n in sorted(all_vtypes_seen.items(), key=lambda x: -x[1]):
        name = NAMES.get(vt, f"+{hex(vt)}")
        flag = "  *** PLAYER PAWN ***" if vt == VT_PAWN else ""
        print(f"  {name}: {n}{flag}")

    if pawn_found:
        print(f"\n*** PAWN FOUND IN {len(pawn_found)} LOCATION(S) ***")
        for path, va, n in pawn_found:
            print(f"  {path} = {hex(va)}: {n}× vtbl=+{hex(VT_PAWN)}")
    else:
        print(f"\n[!] VT_PAWN (vtbl=+{hex(VT_PAWN)}) NOT found anywhere in 3-level tree")
        print(f"    This means either:")
        print(f"    1. No players currently streaming in near you")
        print(f"    2. Player pawn vtable has changed")
        print(f"    3. Player pawns are in a 4th level not reached here")

    print("[done]")


if __name__ == "__main__":
    main()
