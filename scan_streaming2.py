#!/usr/bin/env python3
"""
scan_streaming2.py — minimal, targeted streaming-level scan.

NO bulk memory reads. Every read is <= 16 bytes at a known offset.
Total reads: ~200 max. This should be safe.

Goal: find LoadedLevel inside each of the 4 ULevelStreaming objects,
then read their Actors TArrays and count vtable types.
"""

import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
VT_LEVEL    = 0x13708260   # ULevel vtable offset (confirmed)
VT_A        = 0x13a35960

# confirmed component → position offsets
COMP_POS = {
    0x134cbac0: 0x118,
    0x136f8a00: 0x104,
}

def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def r4(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<i", r)[0] if r else None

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


def try_actor_pos(cr3, av, base, size):
    """Try known component offsets only — no scanning."""
    for comp_off in range(0x240, 0x2c0, 8):
        cv = r8(cr3, av + comp_off)
        if not is_heap(cv) or in_mod(cv, base, size): continue
        vt = vtbl_of(cr3, cv, base, size)
        if vt is None: continue
        trans_off = COMP_POS.get(vt)
        if trans_off is None: continue
        raw = vm_mem.read_virt(cr3, cv + trans_off, 12)
        if raw is None: continue
        try:
            x, y, z = struct.unpack("<3f", raw)
        except: continue
        if (not math.isnan(x) and not math.isnan(y) and not math.isnan(z)
                and abs(x) > 50 and abs(y) > 50 and abs(x) < 5e5 and abs(y) < 5e5
                and -5000 < z < 100000):
            return (comp_off, vt, x, y, z)
    return None


def scan_level(cr3, lv_va, base, size, label):
    """
    Read a ULevel's actor TArrays at known offsets.
    We scan offsets 0x90 .. 0x2000 (step 8) for TArrays — but read
    only the 16-byte TArray header at each offset, NOT the elements yet.
    When we find a credible TArray, read up to 100 element pointers.
    """
    print(f"\n    Level {label}: {hex(lv_va)}")

    # Read vtable to confirm it's a ULevel
    vt = vtbl_of(cr3, lv_va, base, size)
    if vt != VT_LEVEL:
        print(f"      vtbl=+{hex(vt) if vt else '?'} (expected +{hex(VT_LEVEL)}) — skip")
        return

    vtbl_counts = {}
    vta_found   = []
    checked_offs = 0

    # Scan TArray headers in level at 8-byte step, read 16 bytes each
    for off in range(0x90, 0x2800, 8):
        hdr = r16(cr3, lv_va + off)
        if hdr is None: continue
        dp  = struct.unpack_from("<Q", hdr, 0)[0]
        cnt = struct.unpack_from("<i", hdr, 8)[0]
        mx  = struct.unpack_from("<i", hdr, 12)[0]
        if not is_heap(dp) or in_mod(dp, base, size): continue
        if not (1 <= cnt <= 2000) or mx < cnt or mx > 4000: continue

        # Verify first element
        first = r8(cr3, dp)
        if not is_heap(first) or in_mod(first, base, size): continue
        fvt = vtbl_of(cr3, first, base, size)
        if fvt is None: continue

        checked_offs += 1

        # Read up to 100 elements from this TArray
        for i in range(min(cnt, 100)):
            av = r8(cr3, dp + i * 8)
            if not is_heap(av) or in_mod(av, base, size): continue
            vt2 = vtbl_of(cr3, av, base, size)
            if vt2 is None: continue
            vtbl_counts[vt2] = vtbl_counts.get(vt2, 0) + 1
            if vt2 == VT_A and av not in [a for a, *_ in vta_found]:
                vta_found.append((av, off))

    print(f"      TArrays found: {checked_offs}")
    if vtbl_counts:
        top = sorted(vtbl_counts.items(), key=lambda x: -x[1])[:6]
        for vt2, n in top:
            tag = " ← VT_A!" if vt2 == VT_A else ""
            print(f"        vtbl=+{hex(vt2)}: {n}{tag}")

    for av, tarr_off in vta_found:
        pos = try_actor_pos(cr3, av, base, size)
        if pos:
            co, cvt, x, y, z = pos
            print(f"      VT_A {hex(av)}: sub+{hex(co)} vtbl=+{hex(cvt)} → ({x:.1f},{y:.1f},{z:.1f})")
        else:
            print(f"      VT_A {hex(av)}: (position unknown)")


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

    # ── PL and L2 ─────────────────────────────────────────────────────────────
    pl = r8(cr3, gworld + 0x190)
    l2 = r8(cr3, gworld + 0x198)
    print(f"[+] PL={hex(pl) if pl else '?'}  L2={hex(l2) if l2 else '?'}\n")

    print("=" * 55)
    print("[1] Scanning PL and L2")
    if is_heap(pl): scan_level(cr3, pl, base, size, "PL")
    if is_heap(l2) and l2 != pl: scan_level(cr3, l2, base, size, "L2")

    # ── StreamingLevels at GWorld+0x140 ───────────────────────────────────────
    print(f"\n{'='*55}")
    print("[2] StreamingLevels at GWorld+0x140")

    sl_hdr = r16(cr3, gworld + 0x140)
    if not sl_hdr:
        print("  UNREADABLE"); sys.exit(1)
    sl_dp  = struct.unpack_from("<Q", sl_hdr, 0)[0]
    sl_cnt = struct.unpack_from("<i", sl_hdr, 8)[0]
    sl_mx  = struct.unpack_from("<i", sl_hdr, 12)[0]
    print(f"  dp={hex(sl_dp)}  cnt={sl_cnt}  max={sl_mx}")

    if not is_heap(sl_dp) or sl_cnt < 1 or sl_cnt > 100:
        print("  TArray looks invalid"); sys.exit(1)

    for si in range(min(sl_cnt, 16)):
        ls_va = r8(cr3, sl_dp + si * 8)
        if not is_heap(ls_va):
            print(f"\n  [sl{si}] non-heap"); continue
        ls_vt = vtbl_of(cr3, ls_va, base, size)
        print(f"\n  [sl{si}] ULevelStreaming {hex(ls_va)} vtbl=+{hex(ls_vt) if ls_vt else '?'}")

        # Try candidate offsets for LoadedLevel (ULevel*)
        # ULevelStreaming::LoadedLevel is TObjectPtr<ULevel> in UE5
        # Common offsets in UE5.0–5.3: 0xA8, 0xB0, 0xB8, 0xC0, 0xC8,
        #                                0xD0, 0xD8, 0xE0, 0xE8, 0xF0,
        #                                0x100, 0x108, 0x110, 0x118, 0x120,
        #                                0x128, 0x130, 0x138, 0x140, 0x150,
        #                                0x158, 0x160, 0x168, 0x170, 0x178,
        #                                0x180, 0x188, 0x190, 0x198, 0x1a0
        found_level = False
        for lo in range(0xA0, 0x400, 8):
            lv_ptr = r8(cr3, ls_va + lo)
            if not is_heap(lv_ptr) or in_mod(lv_ptr, base, size): continue
            lvt = vtbl_of(cr3, lv_ptr, base, size)
            if lvt != VT_LEVEL: continue
            print(f"    LoadedLevel @ ULevelStreaming+{hex(lo)} = {hex(lv_ptr)}")
            scan_level(cr3, lv_ptr, base, size, f"sl{si}")
            found_level = True
            break

        if not found_level:
            # Show what heap ptrs ARE there (first 6, with vtables only)
            shown = 0
            for lo in range(0x50, 0x400, 8):
                lv_ptr = r8(cr3, ls_va + lo)
                if not is_heap(lv_ptr) or in_mod(lv_ptr, base, size): continue
                lvt = vtbl_of(cr3, lv_ptr, base, size)
                if lvt is None: continue
                print(f"    +{hex(lo)} → {hex(lv_ptr)} vtbl=+{hex(lvt)}")
                shown += 1
                if shown >= 6: break
            if not shown:
                print(f"    (no heap sub-pointers with module vtables found)")

    # ── Quick GWorld[0x800..0x2000] for new sub-objects ───────────────────────
    print(f"\n{'='*55}")
    print("[3] GWorld+0x800..+0x2000: new heap sub-objects with vtables")
    seen_from_prev = set()  # don't reprint known PL/L2
    if is_heap(pl): seen_from_prev.add(pl)
    if is_heap(l2): seen_from_prev.add(l2)

    for off in range(0x800, 0x2000, 8):
        val = r8(cr3, gworld + off)
        if not is_heap(val) or in_mod(val, base, size): continue
        if val in seen_from_prev: continue
        vt = vtbl_of(cr3, val, base, size)
        if vt is None: continue
        seen_from_prev.add(val)
        print(f"  GWorld+{hex(off)} = {hex(val)} vtbl=+{hex(vt)}")

    print("\n[done]")

if __name__ == "__main__":
    main()
