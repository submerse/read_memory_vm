#!/usr/bin/env python3
"""
watch_rotation.py — find camera rotation by watching for f32 triples that
change when you move the mouse in-game.

Method:
  1. Read GWorld raw 32KB + follow all heap/module sub-pointers up to 2 hops
  2. Sample all f32 triples that look like rotation (all values in -360..360,
     at least one non-zero)
  3. Wait, re-sample, print anything that changed
  4. Repeat — move your mouse in-game between iterations

Also scans for FOV (f32 in 50..120) near any rotation candidate.

Run while IN A MATCH with your character spawned. Move the mouse between
each "Press Enter" prompt to see which addresses track your view direction.
"""

import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
VT_LEVEL    = 0x13708260
VT_LEVEL2   = 0x13709280

def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_mod(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = r8(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None

def valid_f32(v):
    return not math.isnan(v) and not math.isinf(v)


def verify_gworld(cr3, gworld, base, size):
    """
    Sanity check: GWorld+0x190 and GWorld+0x198 must point to ULevel objects.
    Returns True if GWorld looks valid, False otherwise.
    """
    ok = True
    for off in [0x190, 0x198]:
        ptr = r8(cr3, gworld + off)
        if not is_heap(ptr):
            print(f"  [sanity] GWorld+{hex(off)}: not a heap pointer ({ptr})")
            ok = False
            continue
        vt = vtbl_of(cr3, ptr, base, size)
        if vt not in (VT_LEVEL, VT_LEVEL2):
            print(f"  [sanity] GWorld+{hex(off)}: ptr={hex(ptr)} vtbl=+{hex(vt) if vt else 'N/A'} (expected ULevel {hex(VT_LEVEL)})")
            ok = False
        else:
            print(f"  [sanity] GWorld+{hex(off)}: OK  ptr={hex(ptr)}  vtbl=+{hex(vt)} (ULevel)")
    return ok

def is_rot_triple(p, y, r):
    return (all(valid_f32(v) and abs(v) <= 360 for v in (p, y, r)) and
            any(abs(v) > 0.01 for v in (p, y, r)))


def collect_candidates(cr3, gworld, base, size):
    """
    Collect (address, pitch, yaw, roll) for all f32 rotation triples reachable
    within 2 hops from GWorld.
    Returns dict: addr -> (p, y, r)
    """
    candidates = {}
    visited = set()

    def scan_buf(buf, base_va, label=""):
        for off in range(0, len(buf) - 12, 4):
            try: p, y, r = struct.unpack_from("<3f", buf, off)
            except: continue
            if not is_rot_triple(p, y, r): continue
            addr = base_va + off
            candidates[addr] = (p, y, r, label + f"+{hex(off)}")

    def scan_obj(va, label, depth):
        if va in visited or depth > 3: return
        visited.add(va)
        # Read more bytes at depth 1 to catch CameraManager data at high offsets within large objects
        read_sz = 0x3000 if depth <= 1 else 0x1500
        raw = vm_mem.read_virt(cr3, va, read_sz)
        if raw is None: return
        scan_buf(raw, va, label)
        if depth >= 3: return
        # Extend pointer scan range: PlayerController/CameraManager ptrs can be at high offsets
        ptr_limit = 0x2800 if depth == 1 else 0x1000
        for poff in range(0x28, min(len(raw)-8, ptr_limit), 8):
            val = struct.unpack_from("<Q", raw, poff)[0]
            if (is_heap(val) or in_mod(val, base, size)) and val not in visited:
                vt = vtbl_of(cr3, val, base, size)
                if vt is not None:
                    scan_obj(val, label + f"→{hex(poff)}({hex(val)})", depth + 1)

    # Start from GWorld
    raw_gw = vm_mem.read_virt(cr3, gworld, 0x8000)
    if raw_gw is None: return candidates
    scan_buf(raw_gw, gworld, "GWorld")

    # Follow GWorld's direct sub-pointers (1 hop)
    for off in range(0x28, min(len(raw_gw)-8, 0x5000), 8):
        val = struct.unpack_from("<Q", raw_gw, off)[0]
        if not (is_heap(val) or in_mod(val, base, size)): continue
        if val in visited: continue
        vt = vtbl_of(cr3, val, base, size)
        if vt is None: continue
        scan_obj(val, f"GWorld+{hex(off)}", 1)

    return candidates


def resample(cr3, addresses):
    """Re-read the current (p,y,r) at each address."""
    result = {}
    for addr in addresses:
        raw = vm_mem.read_virt(cr3, addr, 12)
        if raw is None: continue
        try: p, y, r = struct.unpack("<3f", raw)
        except: continue
        if is_rot_triple(p, y, r):
            result[addr] = (p, y, r)
    return result


def _inline_dump(cr3, rot_addr, base, size, path=""):
    """
    Called automatically when watch_rotation narrows to ≤5 survivors.
    Dumps the structure around rot_addr and traces back to find owning object.
    Still running while in-match so the data is live.
    """
    print(f"\n  ── {hex(rot_addr)} ──────────────────────────────")
    if path:
        print(f"  Path from GWorld: {path}")

    # Find owning object: search up to 0x40000 bytes back for a vtable
    owner_va, owner_vt, dist = None, None, 0
    for back in range(0, 0x40000, 8):
        va = rot_addr - back
        if not is_heap(va): continue
        vt = r8(cr3, va)
        if vt and in_mod(vt, base, size):
            owner_va, owner_vt, dist = va, vt - base, back
            break
    if owner_va:
        print(f"  Owner: {hex(owner_va)} vtbl=+{hex(owner_vt)}  "
              f"rot_addr is at owner+{hex(dist)}")
    else:
        print(f"  Owner: not found within 0x8000 bytes")

    # Dump 0x400 bytes centered on rot_addr
    dump_base = rot_addr - 0x200
    buf = vm_mem.read_virt(cr3, dump_base, 0x500)
    if buf is None:
        print(f"  (cannot read memory)")
        return

    def _looks_world(x, y, z):
        return (all(not math.isnan(v) and not math.isinf(v) for v in (x,y,z)) and
                abs(x) > 500 and abs(y) > 500 and abs(x) < 4e5 and
                abs(y) < 4e5 and -5000 < z < 30000)

    # f64 world-scale positions
    pos_hits = []
    for off in range(0, len(buf) - 24, 8):
        try: x, y, z = struct.unpack_from("<3d", buf, off)
        except: continue
        if _looks_world(x, y, z):
            pos_hits.append((off, "f64", x, y, z))
    # f32 world-scale positions (camera pos in this build is f32)
    for off in range(0, len(buf) - 12, 4):
        try: x, y, z = struct.unpack_from("<3f", buf, off)
        except: continue
        if _looks_world(x, y, z):
            pos_hits.append((off, "f32", x, y, z))
    pos_hits.sort()
    if pos_hits:
        print(f"  World-scale positions (f32 and f64):")
        for off, fmt, x, y, z in pos_hits:
            rel = dump_base + off - rot_addr
            sign = "+" if rel >= 0 else ""
            print(f"    rot_addr{sign}{hex(rel):<6} [{fmt}] ({x:.1f}, {y:.1f}, {z:.1f})")
    else:
        print(f"  World-scale positions: (none)")

    # f32 unit vectors
    uv_hits = []
    for off in range(0, len(buf) - 12, 4):
        try: x, y, z = struct.unpack_from("<3f", buf, off)
        except: continue
        if (all(not math.isnan(v) and not math.isinf(v) for v in (x,y,z)) and
                0.95 < x*x+y*y+z*z < 1.05):
            uv_hits.append((off, x, y, z))
    if uv_hits:
        print(f"  f32 unit vectors (rotation matrix rows):")
        for off, x, y, z in uv_hits[:10]:
            rel = dump_base + off - rot_addr
            sign = "+" if rel >= 0 else ""
            print(f"    rot_addr{sign}{hex(rel):<6} ({x:+.4f}, {y:+.4f}, {z:+.4f})")

    # FOV candidates
    fov_hits = []
    for off in range(0, len(buf) - 4, 4):
        try: v, = struct.unpack_from("<f", buf, off)
        except: continue
        if 50 < v < 120 and not math.isnan(v) and not math.isinf(v):
            fov_hits.append((off, v))
    if fov_hits:
        print(f"  FOV candidates (50-120°):")
        for off, v in fov_hits[:6]:
            rel = dump_base + off - rot_addr
            sign = "+" if rel >= 0 else ""
            print(f"    rot_addr{sign}{hex(rel):<6} {v:.2f}°")

    # Hex dump of the 0x60 bytes centered on rot_addr
    hex_base = rot_addr - 0x30
    hbuf = vm_mem.read_virt(cr3, hex_base, 0x80)
    if hbuf:
        print(f"  Hex (±0x30 of rot_addr):")
        for row in range(0, len(hbuf), 16):
            row_va = hex_base + row
            chunk = hbuf[row:row+16]
            hex_str = ' '.join(f'{b:02x}' for b in chunk)
            floats = []
            for fi in range(0, len(chunk)-3, 4):
                try: f, = struct.unpack_from("<f", chunk, fi)
                except: f = float('nan')
                if not math.isnan(f) and not math.isinf(f) and abs(f) < 1e6:
                    floats.append(f"{f:+7.3f}")
                else:
                    floats.append("   ??? ")
            mark = " <<<" if row_va <= rot_addr < row_va + 16 else ""
            print(f"    {hex(row_va)}: {hex_str:<48}  {' '.join(floats)}{mark}")


def main():
    # Parse --auto N / --still-time N from argv (argparse imports inspect, shadowed locally)
    AUTO_INTERVAL = 0.0
    STILL_TIME = 3.0   # seconds to hold mouse still for noise elimination
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        if argv[i] == "--auto" and i + 1 < len(argv):
            try: AUTO_INTERVAL = float(argv[i+1])
            except ValueError: pass
            i += 2
        elif argv[i].startswith("--auto="):
            try: AUTO_INTERVAL = float(argv[i].split("=",1)[1])
            except ValueError: pass
            i += 1
        elif argv[i] == "--still-time" and i + 1 < len(argv):
            try: STILL_TIME = float(argv[i+1])
            except ValueError: pass
            i += 2
        elif argv[i].startswith("--still-time="):
            try: STILL_TIME = float(argv[i].split("=",1)[1])
            except ValueError: pass
            i += 1
        else:
            i += 1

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
    print(f"[+] GWorld={hex(gworld)}")
    print("[*] GWorld sanity check:")
    if not verify_gworld(cr3, gworld, base, size):
        print("  [!] WARNING: GWorld sanity check FAILED. Results may be wrong.")
    print()

    print("[*] Collecting rotation candidates from GWorld sub-objects (3 hops)…")
    print("    Waiting for active match (will retry every 3s if game is in lobby)…\n")
    snap1 = {}
    while not snap1:
        # GWorld pointer may change between matches — re-read it each attempt
        gw_ptr = r8(cr3, base + GWORLD_OFF)
        if is_heap(gw_ptr):
            gworld = gw_ptr
        t0 = time.time()
        snap1 = collect_candidates(cr3, gworld, base, size)
        if snap1:
            print(f"[+] Found {len(snap1)} rotation candidates in {time.time()-t0:.1f}s\n")
        else:
            print(f"    0 candidates — game likely in lobby/loading. Retrying in 3s…")
            time.sleep(3)
    # Keep labels separate so they survive snap1 overwrite during resample loop
    candidate_labels = {addr: v[3] if len(v) > 3 else "" for addr, v in snap1.items()}

    # ── PHASE 1: hold-still noise elimination ──────────────────────────────────
    # Any address that changes while the mouse is STILL is animation/physics, not camera.
    # Remove those from survivors so the mouse-movement phase only sees real camera candidates.
    print("=" * 60)
    print(f"PHASE 1: Hold mouse COMPLETELY STILL in-game for {STILL_TIME:.0f}s")
    print("         (keep playing but don't move the mouse at all)")
    print("=" * 60)
    if AUTO_INTERVAL > 0:
        time.sleep(STILL_TIME)
    else:
        input(f"\n[Hold mouse still, then press Enter after {STILL_TIME:.0f}s]")

    snap_still = resample(cr3, set(snap1.keys()))
    still_noise = set()
    for addr in list(snap1.keys()):
        v1 = snap1.get(addr)
        v2 = snap_still.get(addr)
        if v1 is None or v2 is None:
            continue  # unreadable — don't noise-classify, keep as candidate
        delta = math.sqrt(sum((a - b) ** 2 for a, b in zip(v1[:3], v2[:3])))
        if delta > 0.1:
            still_noise.add(addr)
    # Advance baseline to post-still snapshot
    for addr, v in snap_still.items():
        if addr in snap1:
            snap1[addr] = v

    survivors = set(snap1.keys()) - still_noise
    all_snap1_keys = survivors.copy()
    print(f"[+] Still-noise removed: {len(still_noise)} addresses (animation/physics)")
    print(f"[+] Remaining camera candidates: {len(survivors)}")
    if not survivors:
        print("[!] 0 candidates remaining — mouse may have moved during still phase, or game is in lobby.")
        print("    Restarting with full candidate set.")
        survivors = set(snap1.keys())
        all_snap1_keys = survivors.copy()

    # ── PHASE 2: mouse-movement narrowing ─────────────────────────────────────
    print()
    if AUTO_INTERVAL > 0:
        print("=" * 60)
        print(f"PHASE 2 AUTO MODE: resampling every {AUTO_INTERVAL:.1f}s — move your mouse now.")
        print("=" * 60)
    else:
        print("=" * 60)
        print("PHASE 2 MANUAL MODE: move your mouse significantly in-game, then press Enter.")
        print("TIP: use --auto 2 to avoid switching windows at all.")
        print("=" * 60)

    rounds = 0
    change_counts = {}       # addr → total number of rounds it changed
    last_change_round = {}   # addr → last round it changed

    while True:
        if AUTO_INTERVAL > 0:
            time.sleep(AUTO_INTERVAL)
        else:
            input("\n[Press Enter after moving mouse in-game]")
        rounds += 1

        # Periodic sanity: re-verify GWorld every 10 rounds
        if rounds % 10 == 1:
            gw_ptr = r8(cr3, base + GWORLD_OFF)
            if is_heap(gw_ptr) and gw_ptr != gworld:
                print(f"  [sanity] GWorld changed: {hex(gworld)} → {hex(gw_ptr)} (new match?)")
                gworld = gw_ptr
            ok = verify_gworld(cr3, gworld, base, size)
            if not ok:
                print("  [sanity] WARNING: GWorld looks wrong — may be in loading/lobby")

        snap2 = resample(cr3, survivors)

        # Diagnostics: snap2 health and max delta
        n_readable = len(snap2)
        all_deltas = []
        changed = {}
        for addr in survivors:
            v1 = snap1.get(addr)
            v2 = snap2.get(addr)
            if v1 is None or v2 is None: continue
            delta = math.sqrt(sum((a-b)**2 for a,b in zip(v1[:3], v2[:3])))
            all_deltas.append((delta, addr, v1, v2))
            if delta > 0.1:
                changed[addr] = (v1, v2, delta)
                change_counts[addr] = change_counts.get(addr, 0) + 1
                last_change_round[addr] = rounds

        max_delta = max(d for d,_,_,_ in all_deltas) if all_deltas else 0.0
        print(f"\nRound {rounds}: {len(changed)} changed (of {len(survivors)} survivors)  "
              f"snap2={n_readable}/{len(survivors)} readable  max_Δ={max_delta:.4f}")

        # If nothing is changing, show top-5 by delta so we know if anything is moving at all
        if not changed and all_deltas:
            top5 = sorted(all_deltas, reverse=True)[:5]
            print("  Top-5 largest deltas (even below threshold):")
            for d, addr, v1, v2 in top5:
                p1,y1,r1 = v1[0],v1[1],v1[2]
                p2,y2,r2 = v2[0],v2[1],v2[2]
                print(f"    {hex(addr)}: pitch {p1:+.3f}→{p2:+.3f}  "
                      f"yaw {y1:+.3f}→{y2:+.3f}  roll {r1:+.3f}→{r2:+.3f}  Δ={d:.4f}")
            if max_delta < 0.01:
                print("  [!] Max delta < 0.01 — are you in an ACTIVE MATCH with character spawned?")
                print("      Lobby / loading screen cameras don't track mouse input.")
            elif max_delta < 0.1:
                print(f"  [!] Values are changing (max Δ={max_delta:.3f}) but below 0.1 threshold.")
                print("      Try moving your mouse a little (even small movement is enough).")

        if changed:
            for addr, (v1, v2, delta) in sorted(changed.items(), key=lambda x: -x[1][2])[:30]:
                p1, y1, r1 = v1[0], v1[1], v1[2]
                p2, y2, r2 = v2[0], v2[1], v2[2]
                n_chg = change_counts.get(addr, 1)
                lbl = candidate_labels.get(addr, "")
                print(f"  {hex(addr):<18}  "
                      f"pitch {p1:+7.2f}→{p2:+7.2f}  "
                      f"yaw {y1:+8.2f}→{y2:+8.2f}  "
                      f"roll {r1:+6.2f}→{r2:+6.2f}  Δ={delta:.2f}  (changed {n_chg}x)  path={lbl}")
                # Check for FOV nearby
                for fov_off in range(-64, 64, 4):
                    fov_addr = addr + fov_off
                    fov_raw = vm_mem.read_virt(cr3, fov_addr, 4)
                    if not fov_raw: continue
                    try: fov, = struct.unpack("<f", fov_raw)
                    except: continue
                    if 50 < fov < 120:
                        print(f"    fov candidate at {hex(fov_addr)} (+{hex(fov_off)}): {fov:.1f}°")
                        break

            # Narrow survivors to only those that changed
            if rounds >= 2:
                survivors = set(changed.keys())
                print(f"\n[Narrowed to {len(survivors)} candidates that changed in both rounds]")
        else:
            print("  (nothing changed — are you actually moving the mouse in-game?)")

        # Prune stale survivors: after narrowing to ≤20, drop any that haven't
        # changed in 5+ consecutive rounds. Vtable false positives change once
        # (on heap allocation) then never again; real rotation changes constantly.
        if rounds >= 5 and len(survivors) <= 20:
            stale = {addr for addr in survivors
                     if rounds - last_change_round.get(addr, 0) >= 5}
            if stale:
                survivors -= stale
                print(f"  [Pruned {len(stale)} stale candidates (no change in 5+ rounds)]")
                for addr in sorted(stale):
                    print(f"    dropped {hex(addr)}  "
                          f"last_change=round {last_change_round.get(addr, 0)}  "
                          f"total_changes={change_counts.get(addr, 0)}")

            # If pruning emptied the survivors, reset to full candidate set
            # so we can try again (e.g. after entering a match late)
            if not survivors:
                survivors = set(all_snap1_keys)
                print(f"  [Reset to {len(survivors)} candidates — all stale, try again in-match]")

        # Update snap1 to snap2 for next delta comparison
        for addr, v in snap2.items():
            if addr in snap1:
                snap1[addr] = v

        if survivors and len(survivors) <= 5:
            print(f"\n[!] Down to {len(survivors)} candidates!")
            print("Confirmed rotation addresses:")
            for addr in survivors:
                v = snap2.get(addr)
                if v:
                    print(f"  {hex(addr)}: pitch={v[0]:.2f} yaw={v[1]:.2f} roll={v[2]:.2f}")
            print("\nMove mouse + Enter a few more times to confirm stability.")

            # Auto-dump the structure around each candidate while still in match
            print("\n[AUTO-DUMP] Scanning structure while still in match…")
            for addr in sorted(survivors):
                _inline_dump(cr3, addr, base, size, candidate_labels.get(addr, ""))


if __name__ == "__main__":
    main()
