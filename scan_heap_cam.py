#!/usr/bin/env python3
"""
scan_heap_cam.py — brute-force heap scan for live camera FRotator.

Bypasses pointer-chain navigation entirely. Scans the Fortnite heap directly
for (FRotator + FOV) patterns, then diffs two snapshots to find what changed
while the mouse was moving.

Strategy:
  1. Scan 0x7fe5000000 → 0x7ff000000000 (try 4KB pages, skip unmapped)
  2. Collect all (pitch,yaw,roll,fov) candidates that look like camera rotation
  3. Snapshot 1 — hold still
  4. Wait MOVE_SECS — user moves mouse in a full circle
  5. Snapshot 2
  6. Report addresses where delta > threshold, focus on yaw-dominated change

Real camera FRotator: yaw changes massively with mouse left/right; pitch changes
with mouse up/down; roll stays near 0.

Usage:
  sudo python3 scan_heap_cam.py
  sudo python3 scan_heap_cam.py --range 0x7fe7000000 0x7fee000000  # custom range
"""

import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME  = 'FortniteClient-Win64'
GWORLD_OFF   = 0x16c79c18
PAGE_SIZE    = 0x1000
# Actual Fortnite heap lives at 48-bit addresses: 0x7feXXXXXXXXXX
# GWorld=0x7fe7..., changed addresses seen at 0x7fea..–0x7fed..
# 16 GB focused range (previous scan showed camera objects live here)
SCAN_START   = 0x7fe700000000   # lowered: GWorld lives at 0x7fe8… so we need to cover that
SCAN_END     = 0x7fee00000000
STILL_SECS   = 5
MOVE_SECS    = 6
DELTA_THRESH = 5.0   # ° — moves >5° between snapshots are camera candidates

def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap_notmod(v, base, size):
    return v is not None and 0x10000 < v < 0x7fffffffffff and not (base <= v < base + size)

def is_rot_triple(p, y, r):
    if any(math.isnan(v) or math.isinf(v) for v in (p, y, r)): return False
    # Camera pitch ≤90°, roll ≤90°, yaw ≤360°. Excludes -247.5 sentinel and large roll noise.
    return (abs(p) <= 90 and abs(r) <= 90 and abs(y) <= 360
            and any(abs(v) > 0.1 for v in (p, y, r)))

def is_fov_val(v):
    if math.isnan(v) or math.isinf(v): return False
    return 40.0 < v < 125.0

def delta3(a, b):
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def scan_range(cr3, start, end, base, size):
    """
    Scan virtual addresses [start, end) in PAGE_SIZE chunks.
    Return dict: va -> (pitch, yaw, roll, fov_offset) for each FMinimalViewInfo-like hit.
    fov_offset is bytes from rot_va to fov_va.
    """
    candidates = {}
    n_pages = (end - start + PAGE_SIZE - 1) // PAGE_SIZE
    scanned = 0
    found_pages = 0

    print(f"  Scanning {hex(start)} → {hex(end)} ({n_pages} pages, 4KB each)…")
    t0 = time.time()

    for page_va in range(start, end, PAGE_SIZE):
        raw = vm_mem.read_virt(cr3, page_va, PAGE_SIZE)
        scanned += 1
        if raw is None:
            continue
        found_pages += 1

        for off in range(0, len(raw) - 16, 4):
            try: p, y, r = struct.unpack_from("<3f", raw, off)
            except: continue
            if not is_rot_triple(p, y, r): continue

            rot_va = page_va + off
            if base <= rot_va < base + size: continue  # skip module range

            # Look for FOV at +12 to +48 bytes (try common offsets first)
            for fov_rel in [12, 16, 20, 24, 28, 32, 36, 40, 44, 48]:
                fov_off = off + fov_rel
                if fov_off + 4 > len(raw): break
                # Also check across page boundary? Skip for simplicity
                try: fov, = struct.unpack_from("<f", raw, fov_off)
                except: continue
                if is_fov_val(fov):
                    candidates[rot_va] = (p, y, r, fov_rel)
                    break

        if scanned % 5000 == 0:
            elapsed = time.time() - t0
            rate = scanned / elapsed if elapsed > 0 else 0
            eta = (n_pages - scanned) / rate if rate > 0 else 0
            print(f"  Progress: {scanned}/{n_pages} pages ({found_pages} mapped)  "
                  f"{rate:.0f} pg/s  ETA {eta:.0f}s", end='\r')

    elapsed = time.time() - t0
    print(f"\n  Done: {scanned} pages scanned, {found_pages} mapped, "
          f"{len(candidates)} candidates  ({elapsed:.1f}s)")
    return candidates


def resample(cr3, candidates, base, size):
    """Re-read (p,y,r) for each candidate. fov_rel preserved from initial scan."""
    result = {}
    for rot_va, (_, _, _, fov_rel) in candidates.items():
        if base <= rot_va < base + size: continue
        raw = vm_mem.read_virt(cr3, rot_va, 12)
        if raw is None: continue
        try: p, y, r = struct.unpack("<3f", raw)
        except: continue
        if not (math.isfinite(p) and math.isfinite(y) and math.isfinite(r)): continue
        if not all(abs(v) <= 360 for v in (p, y, r)): continue
        result[rot_va] = (p, y, r, fov_rel)
    return result


def countdown(msg, secs, go_msg="GO!"):
    for i in range(secs, 0, -1):
        sys.stdout.write(f"\r  {msg} {i}s…  ")
        sys.stdout.flush()
        time.sleep(1)
    sys.stdout.write(f"\r  {go_msg}              \n")
    sys.stdout.flush()


def main():
    scan_start = SCAN_START
    scan_end   = SCAN_END

    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        if argv[i] == "--range" and i + 2 < len(argv):
            try:
                scan_start = int(argv[i+1], 0)
                scan_end   = int(argv[i+2], 0)
            except: pass
            i += 3
        else: i += 1

    print("[*] Auto-detecting…")
    vm_mem.auto_detect()
    procs = list_processes()
    matches = [p for p in procs if 'Fortnite' in p['name']]
    if not matches: sys.exit("[!] No Fortnite process found")
    fort = matches[0] if len(matches) == 1 else matches[
        int(input('\n'.join(f'[{i}] {p["name"]}' for i, p in enumerate(matches)) + '\nselect: ').strip())]

    mods, cr3 = get_modules(fort['ep_pa'], fort['cr3'])
    if not mods: sys.exit("[!] get_modules failed")
    main_mod = next((m for m in mods if MODULE_NAME in m['name']), None)
    if not main_mod: sys.exit("[!] module not found")
    base, size = main_mod['base'], main_mod['size']
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}  module_end={hex(base+size)}")

    gworld = r8(cr3, base + GWORLD_OFF)
    print(f"[+] GWorld={hex(gworld) if gworld else 'FAIL'}")
    print(f"[+] Scan range: {hex(scan_start)} → {hex(scan_end)}")
    print()

    # ── Phase 1: initial scan ─────────────────────────────────────────────────
    print("=" * 60)
    print("PHASE 1: Initial heap scan (hold still, game must be ACTIVE)")
    print("=" * 60)
    print(f"  *** Make sure you are IN an ACTIVE FORTNITE MATCH right now ***")
    print(f"  *** Hold your mouse STILL during the scan                   ***\n")

    candidates = scan_range(cr3, scan_start, scan_end, base, size)

    if not candidates:
        print("[!] No rotation+FOV candidates found. Check scan range or game state.")
        return

    print(f"\n[+] {len(candidates)} initial candidates")

    # ── Phase 2: still snapshot ───────────────────────────────────────────────
    print("\n" + "=" * 60)
    print(f"PHASE 2: Hold STILL for {STILL_SECS}s — baseline snapshot")
    print("=" * 60)
    countdown("Still snapshot in", STILL_SECS)
    snap1 = resample(cr3, candidates, base, size)
    print(f"  Snapshot 1: {len(snap1)} readable candidates")

    # ── Phase 3: mouse movement snapshot ─────────────────────────────────────
    print("\n" + "=" * 60)
    print(f"PHASE 3: *** SWITCH TO FORTNITE AND MOVE MOUSE IN CIRCLES ***")
    print(f"         Keep moving for the entire {MOVE_SECS}s countdown")
    print("=" * 60)
    countdown("Moving snapshot in", MOVE_SECS)
    snap2 = resample(cr3, candidates, base, size)
    print(f"  Snapshot 2: {len(snap2)} readable candidates")

    # ── Phase 4: diff ─────────────────────────────────────────────────────────
    print("\n" + "=" * 60)
    print("PHASE 4: Results — addresses that changed with mouse movement")
    print("=" * 60)

    changed = []
    for va, v1 in snap1.items():
        v2 = snap2.get(va)
        if v2 is None: continue
        d = delta3(v1[:3], v2[:3])
        if d > DELTA_THRESH:
            p1, y1, r1, fov_rel = v1
            p2, y2, r2, _ = v2
            changed.append((d, va, (p1, y1, r1), (p2, y2, r2), fov_rel))

    if not changed:
        print(f"[!] No addresses changed more than {DELTA_THRESH}°")
        print("    Possible reasons:")
        print("    - Mouse not actually moving in-game (game window not focused)")
        print("    - Match ended or player dead (camera static)")
        print("    - Scan range doesn't cover camera memory")
        print()
        # Show top changers anyway
        all_changed = []
        for va, v1 in snap1.items():
            v2 = snap2.get(va)
            if v2 is None: continue
            d = delta3(v1[:3], v2[:3])
            if d > 0.01:
                all_changed.append((d, va, v1[:3], v2[:3], v1[3]))
        all_changed.sort(key=lambda x: -x[0])
        if all_changed:
            print(f"  Top 10 changers (max Δ={all_changed[0][0]:.3f}°):")
            for d, va, r1, r2, fov_rel in all_changed[:10]:
                print(f"    {hex(va)}: Δ={d:.3f}°  "
                      f"({r1[0]:+.2f},{r1[1]:+.2f},{r1[2]:+.2f}) → "
                      f"({r2[0]:+.2f},{r2[1]:+.2f},{r2[2]:+.2f})  fov@+{hex(fov_rel)}")
        return

    # Separate valid (both snapshots finite+in-range) from garbage (inf/FLT_MAX reallocs)
    def both_valid(r1, r2):
        return (all(math.isfinite(v) and abs(v) <= 360 for v in r1) and
                all(math.isfinite(v) and abs(v) <= 360 for v in r2))

    valid   = [(d,va,r1,r2,fr) for d,va,r1,r2,fr in changed if both_valid(r1,r2)]
    garbage = len(changed) - len(valid)

    print(f"\n[+] {len(changed)} addresses changed >{DELTA_THRESH}°  "
          f"({garbage} had inf/FLT_MAX — heap reallocs, skipped)\n")

    if not valid:
        print("[!] No finite-valued changes found. Mouse may not have been moving,")
        print("    or camera is outside the scanned range.")
        print()
        # Fallback: show finite changers regardless of threshold
        finite_any = []
        for va, v1 in snap1.items():
            v2 = snap2.get(va)
            if v2 is None: continue
            r1, r2 = v1[:3], v2[:3]
            if not both_valid(r1, r2): continue
            d = delta3(r1, r2)
            if d > 0.01:
                finite_any.append((d, va, r1, r2, v1[3]))
        finite_any.sort(key=lambda x: -x[0])
        if finite_any:
            print(f"  Top finite changers (best Δ={finite_any[0][0]:.3f}°):")
            for d, va, r1, r2, fr in finite_any[:20]:
                print(f"    {hex(va)}: Δ={d:.3f}°  {r1} → {r2}  fov@+{hex(fr)}")
        return

    valid.sort(key=lambda x: -x[0])
    print(f"[+] {len(valid)} VALID (finite, ≤360°) changes — sorted by delta:\n")

    for d, va, (p1,y1,r1), (p2,y2,r2), fov_rel in valid[:40]:
        raw = vm_mem.read_virt(cr3, va, fov_rel + 4)
        fov = None
        if raw and len(raw) >= fov_rel + 4:
            try: fov, = struct.unpack_from("<f", raw, fov_rel)
            except: pass
        fov_str = f"{fov:.1f}°" if fov is not None and is_fov_val(fov) else f"({fov})"
        yaw_d = abs(y2 - y1)
        pitch_d = abs(p2 - p1)
        tag = ""
        if yaw_d > 20:    tag = " *** BIG YAW — real camera candidate ***"
        elif yaw_d > 5:   tag = " <-- yaw changed"
        elif pitch_d > 5: tag = " <-- pitch changed"
        print(f"  {hex(va)}")
        print(f"    before: p={p1:+.2f} y={y1:+.2f} r={r1:+.2f}")
        print(f"    after:  p={p2:+.2f} y={y2:+.2f} r={r2:+.2f}")
        print(f"    Δ={d:.2f}°  yaw_Δ={yaw_d:.2f}°  fov={fov_str}  fov_rel=+{hex(fov_rel)}{tag}")
        print()

    # ── Phase 5: live-monitor best candidates in this same session ────────────
    # Pick top candidates: prefer realistic FOV, else biggest yaw delta
    def looks_like_camera(p, y, r):
        """Current live values must be in physically plausible camera range."""
        # UE5 camera yaw is always -180..+180. >180 = player body rotation, skip.
        return (math.isfinite(p) and math.isfinite(y) and math.isfinite(r)
                and abs(p) <= 89 and abs(r) <= 10 and abs(y) <= 180)

    def pick_monitors(valid_list, n=5):
        # NO live reads here — camera may free between Phase3 and now.
        # Use snap2 values directly. Phase5 sweep test will confirm.
        # Also: reject dense clusters (same buffer/array gives many nearby addresses).
        ISOLATION = 0x2000  # reject if another candidate is within 8KB

        fov_yaw = []
        fov_only = []
        yaw_only = []
        all_vas = [va for _, va, *_ in valid_list]

        for d, va, (p1,y1,r1), (p2,y2,r2), fov_rel in valid_list:
            # Isolation filter: skip if another candidate is too close
            if any(va != va2 and abs(va - va2) < ISOLATION for va2 in all_vas):
                continue

            # Use snap2 rotation values for plausibility check (no live read)
            if not looks_like_camera(p2, y2, r2):
                continue

            yaw_d = abs(y2 - y1)
            fov = None
            # fov_rel came from Phase1 scan — trust it
            if is_fov_val(fov_rel):  # fov_rel is the scanned FOV value stored separately
                fov = fov_rel

            if yaw_d > 20:
                fov_yaw.append((va, fov_rel, fov, yaw_d))
            elif yaw_d > 5:
                fov_only.append((va, fov_rel, fov, yaw_d))

        picks = (fov_yaw + fov_only)[:n]
        return picks

    monitors = pick_monitors(valid)
    if not monitors:
        monitors = [(valid[0][1], valid[0][4], None, 0)] if valid else []

    if monitors:
        vas = [va for va, *_ in monitors]

        print("\n" + "=" * 60)
        print("PHASE 5: Directional sweep confirmation")
        print("=" * 60)
        for va, fr, fov, yd in monitors:
            fov_str = f"{fov:.1f}°" if fov is not None else "?"
            print(f"  {hex(va)}  fov={fov_str}  yaw_Δ_scan={yd:.1f}°")

        # Read 8 floats (32 bytes) starting 4 bytes before rot_va.
        # Tracks all offsets -4..+24 so we catch misaligned FRotators.
        N_FLOATS = 8
        FLOAT_OFFSETS = list(range(-4, (N_FLOATS - 1) * 4, 4))  # -4, 0, +4, +8, +12, +16, +20, +24

        def read_floats(va):
            raw = vm_mem.read_virt(cr3, va - 4, N_FLOATS * 4)
            if not raw or len(raw) < N_FLOATS * 4: return None
            # Return all values including non-finite; per-field filter in accumulate
            return struct.unpack(f"<{N_FLOATS}f", raw)

        def accumulate(label, duration):
            print(f"\n  >>> {label} for {duration}s <<<")
            # cumulative[va][i] = signed sum of changes in float i
            cumulative = {va: [0.0] * N_FLOATS for va in vas}
            prev       = {va: read_floats(va) for va in vas}
            t_end = time.time() + duration
            while time.time() < t_end:
                sys.stdout.write(f"\r  {t_end - time.time():.1f}s …")
                sys.stdout.flush()
                for va in vas:
                    curr = read_floats(va)
                    if curr is None: continue
                    pv = prev.get(va)
                    if pv is not None:
                        for i, (c, p) in enumerate(zip(curr, pv)):
                            # Skip if either value is non-finite or outside rotation range.
                            # Garbage ints-as-floats (2e33, etc.) are finite but huge —
                            # this filter keeps only plausible rotation/FOV values.
                            if not (math.isfinite(c) and math.isfinite(p)): continue
                            if abs(c) > 360 or abs(p) > 360: continue
                            dy = c - p
                            if dy >  180: dy -= 360
                            if dy < -180: dy += 360
                            cumulative[va][i] += dy
                    prev[va] = curr
                time.sleep(0.04)
            sys.stdout.write("\n")
            return cumulative

        # Quick sanity check before burning 12s on sweeps
        alive = [va for va, *_ in monitors if vm_mem.read_virt(cr3, va, 4)]
        if not alive:
            print("\n[!] ALL candidates are already unreadable — camera freed before Phase 5.")
            print("    Phase 4 took too long, or match transitioned. Try again.")
            return
        print(f"[+] {len(alive)}/{len(monitors)} candidates still readable. Proceeding.\n")

        print("\n  Switch to Fortnite NOW — sweeps start automatically.")
        countdown("RIGHT sweep starting in:", 5, "GO — sweep RIGHT hard!")
        right = accumulate("Sweep RIGHT", 6)
        countdown("LEFT sweep starting in:", 3, "GO — sweep LEFT hard!")
        left  = accumulate("Sweep LEFT",  6)

        # Score each (address, field_offset) pair independently.
        # Camera yaw: big magnitude, opposite signs for right/left sweeps.
        results = []  # (score, r, l, va, field_idx, field_off)
        for va, *_ in monitors:
            rr = right.get(va, [0.0] * N_FLOATS)
            ll = left.get(va,  [0.0] * N_FLOATS)
            for i in range(N_FLOATS):
                r = rr[i]; l = ll[i]
                if (r > 5 and l < -5) or (r < -5 and l > 5):
                    score = min(abs(r), abs(l)) + 0.1 * max(abs(r), abs(l))
                else:
                    score = 0.0
                results.append((score, r, l, va, i, FLOAT_OFFSETS[i]))
        results.sort(reverse=True)

        print(f"\n  {'address':<20}  {'off':>5}  {'right_Σ':>9}  {'left_Σ':>9}  {'score':>7}")
        confirmed = None
        confirmed_off = None
        for score, r, l, va, fi, foff in results[:20]:
            off_str = f"{foff:+d}"
            marker = "  <<< CAMERA YAW" if score > 0 else ""
            print(f"  {hex(va):<20}  {off_str:>5}  {r:>+9.1f}  {l:>+9.1f}  {score:>7.1f}{marker}")
            if score > 0 and confirmed is None:
                confirmed = va
                confirmed_off = foff

        if confirmed is None:
            print("\n[!] No clear winner. Try again — sweep harder for the full 6s.")
        else:
            # confirmed_off is the byte offset of the yaw field relative to rot_va
            yaw_va = confirmed + confirmed_off
            print(f"\n[+] CONFIRMED: rot_va={hex(confirmed)}  yaw_field_offset={confirmed_off:+d}")
            print(f"    Actual yaw VA = {hex(yaw_va)}")
            print(f"    Now run in a second terminal:")
            print(f"    sudo python3 find_cam_chain.py {hex(yaw_va)} --gworld {hex(r8(cr3, base + GWORLD_OFF) if base else 0)}")
            print("\n  Watching confirmed address. Ctrl+C to stop.\n")
            prev_y = None
            try:
                while True:
                    raw_w = vm_mem.read_virt(cr3, yaw_va - 4, 12)
                    if raw_w:
                        p_w, y_w, r_w = struct.unpack("<3f", raw_w)
                        y = y_w
                    else:
                        y = None
                    if y is not None:
                        dy = (y - prev_y) if prev_y is not None else 0.0
                        if dy >  180: dy -= 360
                        if dy < -180: dy += 360
                        if abs(dy) > 0.3:
                            raw = vm_mem.read_virt(cr3, yaw_va - 4, 12)
                            p, yy, rv = struct.unpack("<3f", raw) if raw else (0,0,0)
                            print(f"  p={p:+6.2f}  y={yy:+8.3f}  r={rv:+5.2f}  Δy={dy:+5.1f}")
                        prev_y = y
                    time.sleep(0.04)
            except KeyboardInterrupt:
                print("\n[*] Done.")


if __name__ == "__main__":
    main()
