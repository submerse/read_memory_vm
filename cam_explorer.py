#!/usr/bin/env python3
"""
cam_explorer.py — BFS from GWorld, find every object that contains a
rotation+FOV pattern. Prints the full chain path to each candidate so
we can hardcode a stable pointer chain.

No target address needed. Works even after a scan/Phase5 failure.

Usage:
  sudo python3 cam_explorer.py
  sudo python3 cam_explorer.py --depth 5 --objects 20000

After it prints candidates, move mouse left/right in Fortnite and run
again with --watch to see which candidate's yaw tracks the mouse.
"""

import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
MAX_DEPTH   = 5
MAX_OBJECTS = 15000
OBJ_READ    = 0x800   # bytes read per object when scanning for pointers
ROT_READ    = 0x6000  # bytes read per object when scanning for rotation


def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_mod(v, base, size):
    return size > 0 and base <= v < base + size

def is_fov(v):
    return math.isfinite(v) and 40.0 < v < 130.0

def looks_like_rotation(p, y, r):
    # Camera never rolls in Fortnite. Tight roll filter cuts most noise.
    # Also reject if pitch ≈ roll (shifted read hitting same float twice).
    if not all(math.isfinite(v) for v in (p, y, r)):
        return False
    if abs(p) > 89 or abs(r) > 2 or abs(y) > 180:
        return False
    if abs(p) > 0.1 and abs(r) > 0.1 and abs(p - r) < 0.05:
        return False  # pitch==roll → misaligned read
    return any(abs(v) > 0.05 for v in (p, y, r))


def scan_for_camera(raw, va_base):
    """Scan a raw byte block for (pitch, yaw, roll, fov) patterns.
    Returns list of (offset_in_block, pitch, yaw, roll, fov, fov_rel)."""
    hits = []
    for off in range(0, len(raw) - 28, 4):
        try:
            p, y, r = struct.unpack_from("<3f", raw, off)
        except Exception:
            continue
        if not looks_like_rotation(p, y, r):
            continue
        for fov_rel in [0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28]:
            if off + fov_rel + 4 > len(raw):
                continue
            try:
                fov, = struct.unpack_from("<f", raw, off + fov_rel)
            except Exception:
                continue
            if is_fov(fov):
                hits.append((off, p, y, r, fov, fov_rel))
                break
    return hits


def bfs_explore(cr3, gworld, base, size, max_depth, max_objects):
    """BFS from gworld. At each object also scan for rotation+FOV.
    Returns list of (chain_path, rot_va, p, y, r, fov, fov_rel)."""

    camera_hits = []
    visited = set()
    # queue: (va, path_label, depth)
    queue = [(gworld, "GW", 0)]
    processed = 0

    while queue and processed < max_objects:
        va, path, depth = queue.pop(0)
        if va in visited:
            continue
        visited.add(va)
        processed += 1

        if processed % 500 == 0:
            sys.stdout.write(
                f"\r  [{processed}/{max_objects}] queue={len(queue)} "
                f"cam_hits={len(camera_hits)} depth≤{depth}   ")
            sys.stdout.flush()

        # Read a larger block to scan for rotation+FOV
        raw = vm_mem.read_virt(cr3, va, ROT_READ)
        if raw is None:
            continue

        # Scan for camera-like data
        hits = scan_for_camera(raw, va)
        for off, p, y, r, fov, fov_rel in hits:
            rot_va = va + off
            chain = f"{path}+{hex(off)}"
            camera_hits.append((chain, rot_va, p, y, r, fov, fov_rel))

        # Follow outgoing pointers (use shorter read for pointer scan)
        if depth < max_depth:
            ptr_data = raw[:OBJ_READ]
            for ptr_off in range(0, len(ptr_data) - 8, 8):
                try:
                    ptr = struct.unpack_from("<Q", ptr_data, ptr_off)[0]
                except Exception:
                    continue
                if not is_heap(ptr):
                    continue
                if in_mod(ptr, base, size):
                    continue
                if ptr not in visited:
                    queue.append((ptr, f"{path}+{hex(ptr_off)}", depth + 1))

    sys.stdout.write("\n")
    return camera_hits, processed


def read_rot(cr3, va):
    """Read (p, y, r) at va. Returns None if invalid."""
    raw = vm_mem.read_virt(cr3, va, 12)
    if not raw:
        return None
    p, y, r = struct.unpack("<3f", raw)
    if not (math.isfinite(p) and math.isfinite(y) and math.isfinite(r)):
        return None
    if abs(p) > 89 or abs(r) > 15 or abs(y) > 180:
        return None
    return (p, y, r)


def directional_sweep_test(cr3, candidates, sweep_secs=6):
    """
    Three-phase directional test. Camera is the ONLY object whose yaw
    accumulates in the same direction as the mouse:
      sweep RIGHT → camera yaw net-positive
      sweep LEFT  → camera yaw net-negative
    Animations and physics have no directional correlation with input.
    """
    vas       = [rot_va for _, rot_va, *_ in candidates]
    chain_of  = {rot_va: chain for chain, rot_va, *_ in candidates}

    def accumulate(label, duration):
        """Track cumulative yaw change per address, handling -180/+180 wrap."""
        print(f"\n  >>> {label} for {duration}s <<<")
        cumulative = {va: 0.0 for va in vas}
        prev_yaw   = {}
        for va in vas:
            rot = read_rot(cr3, va)
            if rot: prev_yaw[va] = rot[1]

        t_end = time.time() + duration
        while time.time() < t_end:
            sys.stdout.write(f"\r  {t_end - time.time():.1f}s …")
            sys.stdout.flush()
            for va in vas:
                rot = read_rot(cr3, va)
                if not rot: continue
                y = rot[1]
                if va in prev_yaw:
                    dy = y - prev_yaw[va]
                    if dy >  180: dy -= 360   # wrap-around
                    if dy < -180: dy += 360
                    cumulative[va] += dy
                prev_yaw[va] = y
            time.sleep(0.04)
        sys.stdout.write("\n")
        return cumulative

    print("\n" + "=" * 60)
    print("DIRECTIONAL SWEEP TEST")
    print("Camera: RIGHT sweep → positive sum. LEFT sweep → negative sum.")
    print("=" * 60)
    input("\n  Press Enter, then immediately sweep mouse RIGHT ONLY…")
    right = accumulate("Sweep RIGHT ONLY (keep going)", sweep_secs)

    input("\n  Press Enter, then immediately sweep mouse LEFT ONLY…")
    left  = accumulate("Sweep LEFT ONLY (keep going)", sweep_secs)

    # Score: large right sum AND large left sum with opposite signs = camera
    results = []
    for va in vas:
        r = right.get(va, 0.0)
        l = left.get(va,  0.0)
        # Camera: (r > 0 and l < 0) or (r < 0 and l > 0), both large
        if (r > 10 and l < -10) or (r < -10 and l > 10):
            score = abs(r) + abs(l)
        else:
            score = 0.0
        results.append((score, r, l, va))
    results.sort(reverse=True)

    print(f"\n{'address':<22}  {'right_Σ':>9}  {'left_Σ':>9}  {'score':>7}")
    for score, r, l, va in results:
        marker = "  <<< CAMERA?" if score > 40 else ""
        print(f"  {hex(va):<20}  {r:>+9.1f}  {l:>+9.1f}  {score:>7.1f}{marker}")
        if score > 0:
            print(f"    {chain_of[va]}")

    top = [va for score, r, l, va in results if score > 40]
    if not top:
        top = [results[0][3]] if results else []
        print("\n[!] No clear winner — showing best candidate anyway.")

    print(f"\n[+] Best: {[hex(v) for v in top[:2]]}")
    print("    Move mouse — prints on each yaw change. Ctrl+C to stop.\n")
    prev = {}
    try:
        while True:
            for va in top[:2]:
                rot = read_rot(cr3, va)
                if not rot: continue
                p, y, r = rot
                pv = prev.get(va)
                dy = y - pv[1] if pv else 0.0
                if dy >  180: dy -= 360
                if dy < -180: dy += 360
                prev[va] = (p, y, r)
                if abs(dy) > 0.3:
                    print(f"  {hex(va)}  p={p:+6.2f}  y={y:+8.3f}"
                          f"  r={r:+5.2f}  Δy={dy:+6.1f}")
            time.sleep(0.04)
    except KeyboardInterrupt:
        print("\n[*] Done.")


def main():
    max_depth   = MAX_DEPTH
    max_objects = MAX_OBJECTS
    watch_mode  = False
    override_gworld = None

    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        if argv[i] == "--depth" and i + 1 < len(argv):
            max_depth = int(argv[i+1]); i += 2
        elif argv[i] == "--objects" and i + 1 < len(argv):
            max_objects = int(argv[i+1]); i += 2
        elif argv[i] == "--watch":
            watch_mode = True; i += 1
        elif argv[i] == "--gworld" and i + 1 < len(argv):
            override_gworld = int(argv[i+1], 0); i += 2
        else:
            i += 1

    print("[*] Auto-detecting…")
    vm_mem.auto_detect()
    procs = list_processes()
    matches = [p for p in procs if 'Fortnite' in p['name']]
    if not matches:
        sys.exit("[!] No Fortnite process found")
    fort = matches[0] if len(matches) == 1 else matches[
        int(input('\n'.join(f'[{i}] {p["name"]}'
                            for i, p in enumerate(matches)) + '\nselect: ').strip())]

    mods, cr3 = get_modules(fort['ep_pa'], fort['cr3'])
    base, size = 0, 0
    if mods:
        main_mod = next((m for m in mods if MODULE_NAME in m['name']), None)
        if main_mod:
            base, size = main_mod['base'], main_mod['size']
            print(f"[+] base={hex(base)}  size={hex(size)}")
        else:
            print("[!] module not found — in_mod filter disabled")
    else:
        print("[!] get_modules failed — in_mod filter disabled")

    if override_gworld:
        gworld = override_gworld
    else:
        if not base:
            sys.exit("[!] Need --gworld <addr> or a working module read")
        gworld = r8(cr3, base + GWORLD_OFF)
        if not is_heap(gworld):
            sys.exit(f"[!] GWorld read failed")

    print(f"[+] CR3={hex(cr3)}  GWorld={hex(gworld)}")
    print(f"[+] BFS depth={max_depth}  objects={max_objects}\n")
    print("[*] Scanning… (be in-game with Fortnite running)")

    t0 = time.time()
    hits, visited_count = bfs_explore(cr3, gworld, base, size, max_depth, max_objects)
    elapsed = time.time() - t0

    print(f"[+] BFS done: {visited_count} objects in {elapsed:.1f}s")
    print(f"[+] Found {len(hits)} rotation+FOV candidate(s)\n")

    if not hits:
        print("[!] Nothing found. Try --depth 6 or --objects 30000")
        return

    # Deduplicate by rot_va, keep one per address
    seen = {}
    for chain, rot_va, p, y, r, fov, fov_rel in hits:
        if rot_va not in seen:
            seen[rot_va] = (chain, rot_va, p, y, r, fov, fov_rel)
    unique = list(seen.values())

    print(f"[+] {len(unique)} unique addresses:\n")
    for chain, rot_va, p, y, r, fov, fov_rel in unique:
        print(f"  {hex(rot_va)}")
        print(f"    p={p:+.2f}  y={y:+.2f}  r={r:+.2f}  fov={fov:.1f}°@+{hex(fov_rel)}")
        print(f"    chain: {chain}")
        print()

    if watch_mode or input("\nRun directional sweep test? [y/N] ").strip().lower() == 'y':
        directional_sweep_test(cr3, unique)


if __name__ == "__main__":
    main()
