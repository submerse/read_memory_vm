#!/usr/bin/env python3
"""
track_pawns.py — live tracker for player pawns with 3-level deduped scan.

Key facts:
  - vtbl=+0x13544a30 (VT_PAWN) only appears when players are within server
    relevance range (~100-200m).  Best time to catch them: spawn island / bus
    (all 100 players nearby), or in active combat.
  - L2[6] = 0x7feb9f58f700 is the specific cell that previously held 22 pawns.
  - The level tree is a DAG (heavily cross-referenced) — MUST deduplicate levels
    or the scan balloons to 30k+ iterations.
  - scan3deep.py confirmed: in the entire 3-level tree, only VT_B/ULevel/VT_A
    and a handful of minor types exist between matches. VT_PAWN is absent until
    enemies stream in.

This script:
  1. Scans PL + L2 and their sub-levels (2 levels deep) with deduplication.
  2. SPECIFICALLY watches L2[6] = 0x7feb9f58f700 for actor count changes.
  3. Every 0.5s.  Prints MOVED/NEW/GONE diffs.
  4. When VT_PAWN is found, tries all position strategies immediately.
"""

import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

MODULE_NAME = 'FortniteClient-Win64'
BASE        = 0x7ff72e5d0000   # module base (ASLR disabled in VM)
GWORLD_OFF  = 0x16c79c18

VT_LEVEL    = 0x13708260
VT_LEVEL2   = 0x13709280
LEVEL_TYPES = {VT_LEVEL, VT_LEVEL2}

VT_PAWN     = 0x13544a30   # player pawn (seen 22× on spawn island; streams in when enemies nearby)
VT_A        = 0x13a35960   # persistent zone descriptor (5 stable actors, not players)

WATCH_VTYPES = {VT_PAWN, VT_A}

# Known component vtable → (position offset, format)
# format: "f32" = 3×float32, "f64" = 3×float64 (LWC)
KNOWN_COMP = {
    0x134cbac0: (0x118, "f32"),  # UCapsuleComponent
    0x136f8a00: (0x104, "f32"),  # other SceneComponent
    0x13552be0: (0x18,  "f64"),  # CONFIRMED: actor+0x70→this→+0x18 = player world pos (f64/LWC)
}

# The specific cell that previously held 22 player pawns
PLAYER_CELL = 0x7feb9f58f700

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

def looks_world(x, y, z):
    return (abs(x) > 100 and abs(y) > 100
            and abs(x) < 4e5 and abs(y) < 4e5
            and -2000 < z < 60000)

def read_pos_at(cr3, va, fmt="f32"):
    if fmt == "f64":
        r = vm_mem.read_virt(cr3, va, 24)
        if r is None: return None
        try: x, y, z = struct.unpack("<3d", r)
        except: return None
    else:
        r = vm_mem.read_virt(cr3, va, 12)
        if r is None: return None
        try: x, y, z = struct.unpack("<3f", r)
        except: return None
    if not all(valid_f(v) for v in (x, y, z)): return None
    return (x, y, z)

def scan_for_pos(data, strict=True):
    hits = []
    fn = looks_world if strict else lambda x,y,z: (
        abs(x)<5e5 and abs(y)<5e5 and -2000<z<80000 and (abs(x)+abs(y)+abs(z))>200)
    for off in range(4, len(data) - 11, 4):
        try: x, y, z = struct.unpack_from("<3f", data, off)
        except: continue
        if not all(valid_f(v) for v in (x,y,z)): continue
        if fn(x, y, z): hits.append((off, "f32", x, y, z))
    for off in range(8, len(data) - 23, 8):
        try: x, y, z = struct.unpack_from("<3d", data, off)
        except: continue
        if not all(valid_f(v) for v in (x,y,z)): continue
        if fn(x, y, z): hits.append((off, "f64", x, y, z))
    return hits


def get_actor_pos(cr3, av, base, size):
    raw = vm_mem.read_virt(cr3, av, 0x500)
    if raw is None: return None

    # Strategy 1: known component vtable at any offset
    for co in range(0x50, min(len(raw)-8, 0x4f0), 8):
        cv = struct.unpack_from("<Q", raw, co)[0]
        if not is_heap(cv) or in_mod(cv, base, size): continue
        vt = vtbl_of(cr3, cv, base, size)
        comp = KNOWN_COMP.get(vt) if vt else None
        if comp is None: continue
        trans_off, fmt = comp
        pos = read_pos_at(cr3, cv + trans_off, fmt)
        if pos and looks_world(*pos):
            return (f"+{hex(co)}(vtbl=+{hex(vt)})+{hex(trans_off)}[{fmt}]", *pos)

    # Strategy 2: any module-vtable sub → scan body
    seen = set()
    for poff in range(0x28, min(len(raw)-8, 0x4f8), 8):
        val = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(val) or in_mod(val, base, size) or val in seen: continue
        vt = vtbl_of(cr3, val, base, size)
        if vt is None: continue
        seen.add(val)
        sub = vm_mem.read_virt(cr3, val, 0x300)
        if sub is None: continue
        hits = scan_for_pos(sub, strict=True)
        if hits:
            off, typ, x, y, z = hits[0]
            return (f"+{hex(poff)}(vtbl=+{hex(vt)})+{hex(off)}[{typ}]", x, y, z)

    # Strategy 3: no-module-vtable sub → scan body
    for poff in range(0x28, min(len(raw)-8, 0x4f8), 8):
        val = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(val) or in_mod(val, base, size) or val in seen: continue
        sub = vm_mem.read_virt(cr3, val, 0x200)
        if sub is None: continue
        hits = scan_for_pos(sub, strict=True)
        if hits:
            seen.add(val)
            off, typ, x, y, z = hits[0]
            return (f"+{hex(poff)}(no-vtbl)+{hex(off)}[{typ}]", x, y, z)

    return None


def deep_scan_pawn(cr3, av, base, size):
    """Print full sub-pointer + position table for a PAWN actor.
    Run once on a new PAWN to identify the exact component chain."""
    raw = vm_mem.read_virt(cr3, av, 0x500)
    if raw is None:
        print(f"    UNREADABLE"); return
    print(f"  Deep scan of PAWN {hex(av)}:")
    seen = {}
    for poff in range(0x28, min(len(raw)-8, 0x4f0), 8):
        val = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(val) or in_mod(val, base, size) or val in seen: continue
        vt = vtbl_of(cr3, val, base, size)
        seen[val] = True
        sub = vm_mem.read_virt(cr3, val, 0x300)
        if sub is None: continue
        hits = scan_for_pos(sub, strict=False)
        if hits or vt:
            vt_str = f"vtbl=+{hex(vt)}" if vt else "no-vtbl"
            pos_str = ""
            if hits:
                o, t, x, y, z = hits[0]
                pos_str = f"  → pos@+{hex(o)}[{t}] ({x:.1f},{y:.1f},{z:.1f})"
            print(f"    +{hex(poff)} → {hex(val)} {vt_str}{pos_str}")


def collect_targets_dedup(cr3, lv_va, base, size, watch, seen_levels):
    """
    Scan lv_va for actors in watch + collect ULevel sub-objects.
    seen_levels: set of already-scanned level VAs (deduplication).
    Returns (found_actors {vtbl: set}, new_sub_levels [])
    """
    if lv_va in seen_levels:
        return {}, []
    seen_levels.add(lv_va)

    found = {}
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
            if vt in watch:
                if vt not in found: found[vt] = set()
                found[vt].add(av)
            if vt in LEVEL_TYPES and av not in seen_subs:
                sub_levels.append(av)
                seen_subs.add(av)
    return found, sub_levels


def scan_all_levels(cr3, gworld, base, size):
    """
    2-level deduped scan: PL/L2 → sub-levels.
    Returns {vtbl: set of actor VAs}.
    """
    all_found = {}
    seen_levels = set()
    player_cell_count = None

    for lv_off in [0x190, 0x198]:
        lv_va = r8(cr3, gworld + lv_off)
        if not is_heap(lv_va): continue

        found0, subs1 = collect_targets_dedup(cr3, lv_va, base, size, WATCH_VTYPES, seen_levels)
        for vt, vas in found0.items():
            if vt not in all_found: all_found[vt] = set()
            all_found[vt].update(vas)

        for sl_va in subs1:
            # Check if this is the known player cell
            if sl_va == PLAYER_CELL:
                raw_count = _count_actors(cr3, sl_va, base, size)
                player_cell_count = raw_count

            found1, _ = collect_targets_dedup(cr3, sl_va, base, size, WATCH_VTYPES, seen_levels)
            for vt, vas in found1.items():
                if vt not in all_found: all_found[vt] = set()
                all_found[vt].update(vas)

    return all_found, player_cell_count, len(seen_levels)


def _count_actors(cr3, lv_va, base, size):
    """Quick count of total actors in a level (any vtable type)."""
    total = 0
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
        total += cnt
    return total


def _read_pe_size(cr3, base):
    """Read SizeOfImage from PE optional header."""
    dos = vm_mem.read_virt(cr3, base, 0x40)
    if not dos or dos[:2] != b'MZ': return 0x10000000
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    pe = vm_mem.read_virt(cr3, base + e_lfanew, 0x60)
    if not pe or pe[:4] != b'PE\x00\x00': return 0x10000000
    return struct.unpack_from("<I", pe, 0x18 + 0x38)[0]  # OptionalHeader.SizeOfImage


def main():
    # ── load session files written by find_gworld.py ──────────────────────────
    module_cr3 = None
    heap_cr3   = None
    gworld     = None

    try:
        with open('/tmp/fortnite_module_cr3.txt') as f:
            module_cr3 = int(f.readline().strip(), 16)
    except: pass

    try:
        with open('/tmp/fortnite_cr3.txt') as f:
            heap_cr3 = int(f.readline().strip(), 16)
    except: pass

    try:
        with open('/tmp/fortnite_gworld.txt') as f:
            gworld = int(f.readline().strip(), 16)
    except: pass

    if not module_cr3:
        sys.exit("[!] /tmp/fortnite_module_cr3.txt not found.\n"
                 "    Run first: sudo python3 find_gworld.py")
    if not gworld:
        sys.exit("[!] /tmp/fortnite_gworld.txt not found.\n"
                 "    Run first: sudo python3 find_gworld.py")

    cr3  = heap_cr3 or module_cr3
    base = BASE

    # Verify module readable; get size from PE header
    raw_mz = vm_mem.read_virt(module_cr3, base, 4)
    if raw_mz is None or raw_mz[:2] != b'MZ':
        sys.exit(f"[!] Module not readable at {hex(base)} with CR3={hex(module_cr3)}.\n"
                 "    Re-run find_gworld.py.")
    size = _read_pe_size(module_cr3, base)
    print(f"[+] Module={hex(base)}  size={hex(size)}")

    # Verify GWorld still valid (re-read in case session continued)
    gw_fresh = r8(module_cr3, base + GWORLD_OFF)
    if is_heap(gw_fresh) and gw_fresh != gworld:
        print(f"[*] GWorld updated: {hex(gworld)} → {hex(gw_fresh)}")
        gworld = gw_fresh
    elif not is_heap(gworld):
        sys.exit(f"[!] GWorld={hex(gworld)} looks invalid. Re-run find_gworld.py.")

    print(f"[+] CR3(heap)={hex(cr3)}  module_CR3={hex(module_cr3)}")
    print(f"[+] GWorld={hex(gworld)}\n")
    print(f"[*] Watching player cell {hex(PLAYER_CELL)} for actor count changes.")
    print(f"[*] Scanning every 0.5s. Run during active combat / spawn island.\n")

    prev_positions = {}
    prev_cell_count = None
    iteration = 0

    while True:
        iteration += 1
        t0 = time.time()

        found, cell_count, levels_scanned = scan_all_levels(cr3, gworld, base, size)

        cur_positions = {}
        for vt, vas in found.items():
            vt_name = "PAWN" if vt == VT_PAWN else "VT_A"
            for av in vas:
                result = get_actor_pos(cr3, av, base, size)
                if result:
                    chain, x, y, z = result
                    cur_positions[av] = (vt_name, chain, x, y, z)

        dt = time.time() - t0

        # Only print if something changed OR every 10 iters
        changed = (cur_positions != prev_positions or cell_count != prev_cell_count)
        if changed or iteration % 10 == 1:
            print(f"── iter={iteration}  t={dt:.2f}s  levels={levels_scanned} ──")

            # Player cell watcher
            if cell_count is not None:
                cell_tag = ""
                if prev_cell_count is not None and cell_count != prev_cell_count:
                    cell_tag = f"  *** CHANGED from {prev_cell_count} ***"
                print(f"  [cell] {hex(PLAYER_CELL)}: actor count = {cell_count}{cell_tag}")
                if cell_count != prev_cell_count and cell_count > 2:
                    print(f"  *** PLAYER CELL LOADED with {cell_count} actors! ***")

            # Actor counts
            for vt, vas in sorted(found.items(), key=lambda x: -len(x[1])):
                name = "PAWN(vtbl=+0x13544a30)" if vt == VT_PAWN else f"VT_A(+{hex(vt)})"
                print(f"  {name}: {len(vas)}")

            # Position diffs
            for av, (vt_name, chain, x, y, z) in sorted(cur_positions.items()):
                prev = prev_positions.get(av)
                moved = ""
                if prev and prev[2:5] != (x, y, z):
                    dx = x - prev[2]; dy = y - prev[3]; dz = z - prev[4]
                    moved = f"  MOVED Δ({dx:.1f},{dy:.1f},{dz:.1f})"
                status = "NEW" if av not in prev_positions else "---"
                print(f"  [{status}] {vt_name} {hex(av)}  ({x:.1f},{y:.1f},{z:.1f})  via {chain}{moved}")
            for av in prev_positions:
                if av not in cur_positions:
                    vt_name, chain, x, y, z = prev_positions[av]
                    print(f"  [GONE] {vt_name} {hex(av)}  was ({x:.1f},{y:.1f},{z:.1f})")

            print()

        # Deep-scan the first NEW PAWN to lock in the component chain
        if VT_PAWN in found:
            new_pawns = found[VT_PAWN] - set(prev_positions.keys())
            if new_pawns and not hasattr(main, '_pawn_chain_found'):
                av_sample = next(iter(new_pawns))
                print(f"  [auto deep-scan of first new PAWN {hex(av_sample)}]")
                deep_scan_pawn(cr3, av_sample, base, size)
                main._pawn_chain_found = True

        prev_positions = cur_positions
        prev_cell_count = cell_count

        elapsed = time.time() - t0
        sleep_time = max(0, 0.5 - elapsed)
        time.sleep(sleep_time)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[stopped]")
