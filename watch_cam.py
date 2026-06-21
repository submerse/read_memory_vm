#!/usr/bin/env python3
"""
watch_cam.py — focused camera rotation watcher.

Finds live camera FRotator (pitch, yaw, roll) by:
  A) Scanning actor-range GWorld sub-objects (vtbl 0x135..0x144) and their
     HEAP (non-module) sub-objects for (FRotator + FOV) pairs
  B) Scanning ULevel sub-objects for view-cache objects with vFOV 39-57°

Then:
  Phase 1 — hold still to eliminate noise (animation, physics)
  Phase 2 — move mouse; surviving changing addresses = camera rotation

Usage:
  sudo python3 watch_cam.py [--auto <interval_s>]
  sudo python3 watch_cam.py --auto 8    # 8s between rounds; gives time to alt-tab to game
"""

import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
VT_LEVEL    = 0x13708260
VT_LEVEL2   = 0x13709280

STILL_TIME      = 1.5   # seconds to hold still
STILL_THRESHOLD = 2.0   # °: only remove addresses moving >2° while mouse still
MOVE_THRESHOLD  = 0.1   # °: minimum change to count as mouse-movement response

def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def r4f(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    try: return struct.unpack("<f", r)[0] if r else None
    except: return None

def is_heap(v):
    """True for any user-space non-null pointer."""
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_mod(v, base, size):
    return base <= v < base + size

def is_heap_notmod(v, base, size):
    """True only for heap addresses outside the module mapping."""
    return is_heap(v) and not in_mod(v, base, size)

def vtbl_of(cr3, va, base, size):
    """Return vtable RVA if va is a module-vtable object, else None."""
    if not is_heap(va): return None
    vt = r8(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None

def valid_f(v):
    return v is not None and not math.isnan(v) and not math.isinf(v)

def is_rot_triple(p, y, r):
    return (all(valid_f(v) and abs(v) <= 360 for v in (p, y, r)) and
            any(abs(v) > 0.01 for v in (p, y, r)))

def is_fov(v):
    return valid_f(v) and 40 < v < 130

def read_rot(cr3, va):
    raw = vm_mem.read_virt(cr3, va, 12)
    if not raw: return None
    try: p, y, r = struct.unpack("<3f", raw)
    except: return None
    return (p, y, r) if is_rot_triple(p, y, r) else None


def scan_for_rots_heap(cr3, obj_va, base, size, prefix, scan_size=0x8000,
                       fov_min=40, fov_max=130, fov_window=48):
    """
    Scan obj_va (must be heap, not module) for (FRotator + FOV) pairs.
    Only returns candidates whose address is also in heap range (not module).
    """
    if not is_heap_notmod(obj_va, base, size):
        return {}
    raw = vm_mem.read_virt(cr3, obj_va, scan_size)
    if raw is None:
        return {}
    result = {}
    for off in range(0, len(raw) - 16, 4):
        try: p, y, r = struct.unpack_from("<3f", raw, off)
        except: continue
        if not is_rot_triple(p, y, r): continue
        rot_va = obj_va + off
        if in_mod(rot_va, base, size): continue  # skip static module data
        for fov_off in range(off + 12, min(len(raw) - 4, off + fov_window), 4):
            try: fov, = struct.unpack_from("<f", raw, fov_off)
            except: continue
            if fov_min < fov < fov_max and fov_off != off and fov_off != off+4 and fov_off != off+8:
                lbl = f"{prefix}+{hex(off)} fov@+{hex(fov_off-off)}={fov:.1f}"
                result[rot_va] = (p, y, r, lbl)
                break
    return result


def collect_group_a(cr3, gworld, base, size):
    """
    Group A: scan GWorld actor-range sub-objects (vtbl 0x135..0x144) and their
    HEAP sub-objects (not module-mapped) for FRotator + FOV.
    """
    candidates = {}

    # GWorld offsets where actor-range objects were found in previous sessions
    gw_offsets = list(range(0x28, 0x6000, 8))

    raw_gw = vm_mem.read_virt(cr3, gworld, 0x6000)
    if raw_gw is None:
        return candidates

    actor_objs = []
    for gw_off in range(0x28, min(len(raw_gw) - 8, 0x6000), 8):
        obj_va = struct.unpack_from("<Q", raw_gw, gw_off)[0]
        if not is_heap_notmod(obj_va, base, size): continue
        vt = vtbl_of(cr3, obj_va, base, size)
        if vt is None: continue
        vt_hi = vt >> 16
        if not (0x1350 <= vt_hi <= 0x1450): continue
        actor_objs.append((gw_off, obj_va, vt))

    for gw_off, obj_va, obj_vt in actor_objs:
        prefix = f"A:GW+{hex(gw_off)}(vtbl+{hex(obj_vt)})"

        # Scan the actor object itself (in heap range = no module filter needed here)
        hits = scan_for_rots_heap(cr3, obj_va, base, size, prefix, scan_size=0x4000)
        candidates.update(hits)

        # Scan its sub-objects — but only follow HEAP (non-module) pointers
        raw_obj = vm_mem.read_virt(cr3, obj_va, 0x1000)
        if raw_obj is None: continue
        for poff in range(0x28, min(len(raw_obj) - 8, 0x1000), 8):
            sub_va = struct.unpack_from("<Q", raw_obj, poff)[0]
            if not is_heap_notmod(sub_va, base, size): continue  # skip module-range
            sub_vt = vtbl_of(cr3, sub_va, base, size)
            if sub_vt is None: continue
            sub_prefix = f"A:GW+{hex(gw_off)}+{hex(poff)}(vtbl+{hex(sub_vt)})"
            hits = scan_for_rots_heap(cr3, sub_va, base, size, sub_prefix, scan_size=0x8000)
            candidates.update(hits)

    return candidates


def collect_group_b(cr3, gworld, base, size):
    """
    Group B: GWorld ULevel sub-objects with view-cache signature (FOV 39-57° vertical).
    Only returns heap-range rotation addresses.
    """
    candidates = {}

    for lv_off in [0x190, 0x198]:
        lv_va = r8(cr3, gworld + lv_off)
        if not is_heap_notmod(lv_va, base, size): continue
        vt = vtbl_of(cr3, lv_va, base, size)
        if vt not in (VT_LEVEL, VT_LEVEL2): continue

        raw_lv = vm_mem.read_virt(cr3, lv_va, 0x2000)
        if raw_lv is None: continue

        for poff in range(0x28, min(len(raw_lv) - 8, 0x1800), 8):
            sub_va = struct.unpack_from("<Q", raw_lv, poff)[0]
            if not is_heap_notmod(sub_va, base, size): continue
            sub_vt = vtbl_of(cr3, sub_va, base, size)
            if sub_vt is None: continue
            sub_prefix = f"B:GW+{hex(lv_off)}+{hex(poff)}(vtbl+{hex(sub_vt)})"
            hits = scan_for_rots_heap(cr3, sub_va, base, size, sub_prefix,
                                      scan_size=0x6000, fov_min=39, fov_max=57, fov_window=32)
            candidates.update(hits)

    return candidates


def resample(cr3, addresses, verbose=False):
    result = {}
    ok = fail = 0
    for addr, v in addresses.items():
        lbl = v[3] if len(v) > 3 else ''
        t = read_rot(cr3, addr)
        if t:
            result[addr] = (*t, lbl)
            ok += 1
        else:
            fail += 1
    if verbose:
        print(f"  [resample] {ok} ok / {fail} failed reads")
    return result


def delta3(a, b):
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a[:3], b[:3])))


def countdown(msg, seconds):
    for i in range(seconds, 0, -1):
        print(f"\r{msg} {i}s...   ", end='', flush=True)
        time.sleep(1)
    print()


def main():
    AUTO_INTERVAL = 0.0
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        if argv[i] == "--auto" and i + 1 < len(argv):
            try: AUTO_INTERVAL = float(argv[i + 1])
            except: pass
            i += 2
        else:
            i += 1

    print("[*] Auto-detecting…")
    vm_mem.auto_detect()
    procs = list_processes()
    matches = [p for p in procs if 'Fortnite' in p['name']]
    if not matches:
        sys.exit("[!] No Fortnite process found")
    fort = matches[0] if len(matches) == 1 else matches[
        int(input('\n'.join(f'[{i}] {p["name"]}' for i, p in enumerate(matches)) + '\nselect: ').strip())]

    mods, cr3 = get_modules(fort['ep_pa'], fort['cr3'])
    if not mods: sys.exit("[!] get_modules failed")
    main_mod = next((m for m in mods if MODULE_NAME in m['name']), None)
    if not main_mod: sys.exit("[!] module not found")
    base, size = main_mod['base'], main_mod['size']
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}  mod_size={hex(size)}")

    gworld = r8(cr3, base + GWORLD_OFF)
    if not is_heap_notmod(gworld, base, size):
        sys.exit(f"[!] GWorld invalid: {hex(gworld) if gworld else 'None'}")
    print(f"[+] GWorld={hex(gworld)}\n")

    print("[*] Scanning Group A (actor-range GWorld sub-objects, heap-only)…")
    ga = collect_group_a(cr3, gworld, base, size)
    print(f"    {len(ga)} candidates")

    print("[*] Scanning Group B (ULevel view-cache, vFOV 39-57°, heap-only)…")
    gb = collect_group_b(cr3, gworld, base, size)
    print(f"    {len(gb)} candidates")

    all_candidates = {**ga, **gb}
    if not all_candidates:
        print("[!] No candidates found. Are you in an active match?")
        print("    (GWorld found OK; no heap rotation+FOV pairs reachable from it)")
        return

    print(f"[+] Total: {len(all_candidates)} candidates (all in heap range)\n")

    snap1 = dict(all_candidates)

    # ── PHASE 1: hold still ────────────────────────────────────────────────────
    print("=" * 60)
    print(f"PHASE 1: Hold mouse COMPLETELY STILL for {STILL_TIME:.0f}s")
    print("=" * 60)
    if AUTO_INTERVAL > 0:
        countdown("Holding still for", int(STILL_TIME))
    else:
        input(f"[Hold still, then press Enter]")

    snap_still = resample(cr3, snap1, verbose=True)
    still_noise = set()
    for addr, v1 in snap1.items():
        v2 = snap_still.get(addr)
        if v2 and delta3(v1, v2) > STILL_THRESHOLD:
            still_noise.add(addr)
    for addr, v in snap_still.items():
        if addr in snap1:
            snap1[addr] = v

    survivors = {addr: v for addr, v in snap1.items() if addr not in still_noise}
    print(f"[+] Still-noise removed: {len(still_noise)} (moved >{STILL_THRESHOLD}° while still)")
    print(f"[+] Surviving candidates: {len(survivors)}")
    for addr, v in sorted(survivors.items()):
        p, y, r = v[:3]
        lbl = v[3] if len(v) > 3 else ''
        print(f"    {hex(addr)}: pitch={p:+.2f} yaw={y:+.2f} roll={r:+.2f}  {lbl}")

    if not survivors:
        print("[!] All candidates changed during still phase.")
        print("    Either still-threshold too tight, or not in active match.")
        survivors = dict(snap1)

    # ── PHASE 2: mouse-movement narrowing ─────────────────────────────────────
    print()
    print("=" * 60)
    print(f"PHASE 2: Move your mouse in-game — watching for changes")
    if AUTO_INTERVAL > 0:
        print(f"  Auto-interval: {AUTO_INTERVAL:.0f}s")
        print(f"  *** SWITCH TO FORTNITE WINDOW NOW and keep moving the mouse ***")
    print("=" * 60)

    rounds = 0
    cur_survivors = dict(survivors)
    change_counts = {}
    last_change_round = {}

    while True:
        if AUTO_INTERVAL > 0:
            countdown("Next sample in", int(AUTO_INTERVAL))
        else:
            input("\n[Move mouse in-game, then press Enter here]")

        rounds += 1
        snap2 = resample(cr3, cur_survivors, verbose=(rounds == 1))

        if not snap2:
            print(f"  [!] Round {rounds}: ALL reads failed (CR3 stale? game closed?)")
            continue

        changed = {}
        for addr, v1 in cur_survivors.items():
            v2 = snap2.get(addr)
            if v2 is None: continue
            d = delta3(v1, v2)
            if d > MOVE_THRESHOLD:
                changed[addr] = (v1, v2, d)
                change_counts[addr] = change_counts.get(addr, 0) + 1
                last_change_round[addr] = rounds

        print(f"\nRound {rounds}: {len(changed)} changed (of {len(cur_survivors)} active)  "
              f"max_Δ={max((x[2] for x in changed.values()), default=0):.4f}°")

        for addr, (v1, v2, d) in sorted(changed.items(), key=lambda x: -x[1][2]):
            p1, y1, r1 = v1[:3]
            p2, y2, r2 = v2[:3]
            lbl = v1[3] if len(v1) > 3 else ''
            print(f"  {hex(addr)}: Δ={d:.3f}°  "
                  f"pitch {p1:+.2f}→{p2:+.2f}  yaw {y1:+.2f}→{y2:+.2f}  "
                  f"roll {r1:+.2f}→{r2:+.2f}  (#{change_counts.get(addr, 1)})  {lbl}")

        if rounds >= 2 and changed:
            cur_survivors = {addr: snap2[addr] for addr in changed if addr in snap2}
            print(f"  [Narrowed to {len(cur_survivors)} candidates]")
        else:
            for addr, v in snap2.items():
                if addr in cur_survivors:
                    cur_survivors[addr] = v

        if rounds >= 5 and len(cur_survivors) <= 20:
            stale = {a for a in cur_survivors
                     if rounds - last_change_round.get(a, 0) >= 5}
            if stale:
                for a in stale:
                    del cur_survivors[a]
                print(f"  [Pruned {len(stale)} stale (no change in 5 rounds)]")

        if not cur_survivors:
            print("  [Reset to all phase-1 survivors]")
            cur_survivors = dict(survivors)

        if 0 < len(cur_survivors) <= 3:
            print("\n[!] Down to final candidates:")
            for addr, v in cur_survivors.items():
                p, y, r = v[:3]
                lbl = v[3] if len(v) > 3 else ''
                print(f"  {hex(addr)}: pitch={p:+.3f}° yaw={y:+.3f}° roll={r:+.3f}°")
                print(f"    Path: {lbl}")
                fov = r4f(cr3, addr + 12)
                if fov and is_fov(fov):
                    print(f"    FOV at +12: {fov:.2f}°")
                    print(f"    WINNER — wire this address into esp.py")


if __name__ == "__main__":
    main()
