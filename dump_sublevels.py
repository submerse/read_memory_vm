#!/usr/bin/env python3
"""
dump_sublevels.py — full vtable distribution of every sub-level in PL and L2.

For each ULevel sub-object found in PL or L2's TArrays, scans its actor lists
and reports ALL vtable types and counts. This gives a complete map of what's
currently loaded so we can spot player pawn cells.

Also checks GWorld[0x500..0x2000] for any additional Levels TArrays.
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME  = 'FortniteClient-Win64'
GWORLD_OFF   = 0x16c79c18

VT_LEVEL     = 0x13708260
VT_LEVEL2    = 0x13709280
LEVEL_TYPES  = {VT_LEVEL, VT_LEVEL2}

VT_PAWN      = 0x13544a30
VT_A         = 0x13a35960
VT_B         = 0x13a37d40

# Human-readable names for known vtables
NAMES = {
    VT_LEVEL:  "ULevel",
    VT_LEVEL2: "ULevel2",
    VT_PAWN:   "**PAWN**",
    VT_A:      "VT_A",
    VT_B:      "VT_B(zone)",
    0x134cbac0: "UCapsule",
    0x136f8a00: "SceneComp",
    0x136d4260: "?136d4260",
    0x138fcbc0: "?138fcbc0",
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


def vttype_counts(cr3, lv_va, base, size, max_actors=300):
    """Scan level TArrays at 0x90..0x2800, return {vtbl: count} for all actors."""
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


def scan_one_level(cr3, lv_va, base, size, label=""):
    """
    Scan a level. Returns (sub_levels, vttype_counts).
    sub_levels = list of ULevel* sub-objects found in TArrays.
    """
    counts = vttype_counts(cr3, lv_va, base, size)

    # Collect ULevel sub-objects
    sub_levels = []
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
            if vt in LEVEL_TYPES and av not in sub_levels:
                sub_levels.append(av)

    return sub_levels, counts


def fmt_counts(counts, top_n=6):
    items = sorted(counts.items(), key=lambda x: -x[1])[:top_n]
    parts = []
    for vt, n in items:
        name = NAMES.get(vt, f"+{hex(vt)}")
        parts.append(f"{name}×{n}")
    return "  ".join(parts) if parts else "(empty)"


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

    # ── Extra GWorld scan: offsets 0x500..0x2000 ──────────────────────────────
    print("[0] Scanning GWorld[0x500..0x2000] for ULevel TArrays or pointers:")
    extra_levels = []
    for off in range(0x500, 0x2000, 8):
        val = r8(cr3, gworld + off)
        if not is_heap(val) or in_mod(val, base, size): continue
        vt = vtbl_of(cr3, val, base, size)
        if vt in LEVEL_TYPES and val not in {pl, l2}:
            print(f"  GWorld+{hex(off)} = {hex(val)} vtbl=+{hex(vt)}")
            extra_levels.append(val)
        # Also check if it looks like a TArray pointer to ULevel objects
        hdr = r16(cr3, gworld + off)
        if hdr is None: continue
        dp  = struct.unpack_from("<Q", hdr, 0)[0]
        cnt = struct.unpack_from("<i", hdr, 8)[0]
        mx  = struct.unpack_from("<i", hdr, 12)[0]
        if not is_heap(dp) or in_mod(dp, base, size): continue
        if not (1 <= cnt <= 500) or mx < cnt or mx > 1000: continue
        first = r8(cr3, dp)
        if not is_heap(first) or in_mod(first, base, size): continue
        fvt = vtbl_of(cr3, first, base, size)
        if fvt in LEVEL_TYPES:
            print(f"  GWorld+{hex(off)}: TArray dp={hex(dp)} cnt={cnt}  (first elem vtbl=+{hex(fvt)})")
    if not extra_levels:
        print("  (none found)")

    # ── PL and L2 ─────────────────────────────────────────────────────────────
    total_pawn = 0

    for lv_va, label in [(pl, "PL"), (l2, "L2")]:
        if not is_heap(lv_va): continue
        print(f"\n{'='*60}")
        print(f"[{label}] {hex(lv_va)}")

        sub_levels, top_counts = scan_one_level(cr3, lv_va, base, size, label)
        print(f"  Direct actor types: {fmt_counts(top_counts)}")
        print(f"  ULevel sub-objects found: {len(sub_levels)}")

        if VT_PAWN in top_counts:
            print(f"  *** {top_counts[VT_PAWN]}× PAWN in {label} directly ***")
            total_pawn += top_counts[VT_PAWN]

        # Scan each sub-level
        for i, sl_va in enumerate(sub_levels):
            sl_vt = vtbl_of(cr3, sl_va, base, size)
            sc, _ = scan_one_level(cr3, sl_va, base, size)
            counts = vttype_counts(cr3, sl_va, base, size)
            if not counts: continue

            total = sum(counts.values())
            pawn_n = counts.get(VT_PAWN, 0)
            pawn_tag = f"  *** {pawn_n}× PAWN ***" if pawn_n else ""
            interesting = {vt: n for vt, n in counts.items()
                          if vt not in {VT_A, VT_B, VT_LEVEL, VT_LEVEL2}}
            has_interesting = bool(interesting) or pawn_n

            if has_interesting:
                print(f"\n  [{i:2d}] SUB {hex(sl_va)} vtbl=+{hex(sl_vt) if sl_vt else '?'}  "
                      f"total={total}{pawn_tag}")
                print(f"       {fmt_counts(counts)}")
                if sc:
                    print(f"       (has {len(sc)} deeper sub-levels)")
                if pawn_n:
                    total_pawn += pawn_n
            else:
                # Boring sub-level — just print one-liner
                top3 = sorted(counts.items(), key=lambda x: -x[1])[:3]
                top3_str = "  ".join(f"{NAMES.get(vt, f'+{hex(vt)}')}×{n}" for vt, n in top3)
                print(f"  [{i:2d}] {hex(sl_va)}  {top3_str}")

    # ── Any extra levels found ────────────────────────────────────────────────
    if extra_levels:
        print(f"\n{'='*60}")
        print(f"[Extra levels from GWorld>0x500]")
        for lv_va in extra_levels:
            _, counts = scan_one_level(cr3, lv_va, base, size)
            print(f"  {hex(lv_va)}: {fmt_counts(counts)}")

    print(f"\n{'='*60}")
    print(f"[+] Total PAWN (vtbl=+{hex(VT_PAWN)}) across all levels: {total_pawn}")
    print("[done]")


if __name__ == "__main__":
    main()
