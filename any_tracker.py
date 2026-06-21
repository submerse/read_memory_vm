#!/usr/bin/env python3
"""
any_tracker.py — find ALL changing positions across all known actor types.

For every vtbl=+0x13a35960 and vtbl=+0x13a37d40 actor:
  - Try EVERY heap sub-pointer in the first 0x500 bytes as potential component
  - For each valid sub-object (has vtable), read floats at +0x118 and +0x110
  - Track which (actor, sub-off, float-off) tuples CHANGE between iterations
  - The ones that change ARE position data; the ones that don't are static.

Also prints ALL float triples (|x|>200, |y|>200, |x|<3e5, |y|<3e5, any z)
so we catch z=0 positions too.

Outputs only CHANGED entries after first 2 iterations.
"""

import struct, sys, os, time, math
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

def read_f3(cr3, va):
    """Read 3 floats at va, return None on bad values."""
    r = vm_mem.read_virt(cr3, va, 12)
    if r is None: return None
    try:
        x, y, z = struct.unpack("<3f", r)
    except: return None
    if any(math.isnan(v) or math.isinf(v) for v in [x, y, z]): return None
    return (x, y, z)

def looks_like_position(x, y, z):
    """Does this triple look like a world coordinate?"""
    # Must have non-trivial XY and be within map
    return (abs(x) > 200 and abs(y) > 200
            and abs(x) < 3e5 and abs(y) < 3e5
            and -5000 < z < 80000)

def scan_actor_positions(cr3, actor_va, base, size):
    """
    Scan actor for all sub-pointers and return dict of
    (actor_va, sub_off, float_off) → (x,y,z).
    """
    result = {}
    raw = vm_mem.read_virt(cr3, actor_va, 0x500)
    if raw is None: return result

    # Check the actor itself directly for positions
    for foff in range(0, len(raw) - 11, 4):
        pos = None
        try:
            x, y, z = struct.unpack_from("<3f", raw, foff)
        except: continue
        if any(math.isnan(v) or math.isinf(v) for v in [x, y, z]): continue
        if looks_like_position(x, y, z):
            result[(actor_va, 0, foff)] = (x, y, z)

    # Follow each 8-byte-aligned heap sub-pointer (non-module)
    for poff in range(0x28, len(raw) - 8, 8):
        val = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(val) or in_module(val, base, size): continue
        vt = vtbl_of(cr3, val, base, size)
        if vt is None: continue  # require vtable

        sub = vm_mem.read_virt(cr3, val, 0x300)
        if sub is None: continue

        for foff in range(0, len(sub) - 11, 4):
            try:
                x, y, z = struct.unpack_from("<3f", sub, foff)
            except: continue
            if any(math.isnan(v) or math.isinf(v) for v in [x, y, z]): continue
            if looks_like_position(x, y, z):
                result[(actor_va, poff, foff)] = (x, y, z)

    return result


def gather_actors(cr3, gworld, base, size):
    actors = {}
    for lv_off, label in ((0x190, "PL"), (0x198, "L2")):
        lv = ru64(cr3, gworld + lv_off)
        if not is_heap(lv) or in_module(lv, base, size): continue
        raw = vm_mem.read_virt(cr3, lv, 0x6000)
        if raw is None: continue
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
                if vt in (VT_A, VT_B) and av not in actors:
                    actors[av] = (label, vt)
    return actors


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
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}")
    print("[*] Scanning all actors for ANY position change — MOVE YOUR CHARACTER — Ctrl-C to stop\n")

    prev_all = {}
    iteration = 0

    while True:
        gworld = ru64(cr3, base + GWORLD_OFF)
        if not is_heap(gworld):
            time.sleep(2); continue

        actors = gather_actors(cr3, gworld, base, size)
        now_all = {}

        for av, (label, vt) in actors.items():
            positions = scan_actor_positions(cr3, av, base, size)
            for key, pos in positions.items():
                now_all[key] = pos

        ts = time.strftime("%H:%M:%S")
        print(f"── {ts}  iter={iteration}  actors={len(actors)}  pos_candidates={len(now_all)} ──")

        if iteration == 0:
            # First pass: dump all candidates grouped by actor
            print("  [First pass — all position candidates]")
            by_actor = {}
            for (av, poff, foff), pos in sorted(now_all.items()):
                by_actor.setdefault(av, []).append((poff, foff, pos))
            for av, entries in sorted(by_actor.items()):
                lbl, vt = actors.get(av, ("??", 0))
                print(f"  {lbl} {hex(av)} vtbl=+{hex(vt)}")
                for poff, foff, (x, y, z) in entries[:4]:
                    loc = f"sub@+{hex(poff)}+{hex(foff)}" if poff else f"direct@+{hex(foff)}"
                    print(f"    {loc}: ({x:.1f},{y:.1f},{z:.1f})")
                if len(entries) > 4:
                    print(f"    ... +{len(entries)-4} more")
        else:
            # Subsequent passes: show CHANGED entries
            changed = {}
            new_entries = {}
            gone = {}
            for key, pos in now_all.items():
                if key not in prev_all:
                    new_entries[key] = pos
                elif prev_all[key] != pos:
                    changed[key] = (prev_all[key], pos)
            for key in prev_all:
                if key not in now_all:
                    gone[key] = prev_all[key]

            if changed:
                print(f"  *** {len(changed)} POSITIONS CHANGED ***")
                for (av, poff, foff), (old, new) in changed.items():
                    lbl, vt = actors.get(av, ("??", 0))
                    loc = f"sub@+{hex(poff)}+{hex(foff)}" if poff else f"direct@+{hex(foff)}"
                    print(f"  MOVED  {lbl} {hex(av)} vtbl=+{hex(vt)}")
                    print(f"    {loc}: ({old[0]:.1f},{old[1]:.1f},{old[2]:.1f}) → ({new[0]:.1f},{new[1]:.1f},{new[2]:.1f})")
            if new_entries:
                print(f"  {len(new_entries)} new position candidates appeared")
            if not changed and not new_entries:
                print(f"  (no changes from previous iteration)")

        prev_all = now_all
        iteration += 1
        print()
        time.sleep(2)


if __name__ == "__main__":
    main()
