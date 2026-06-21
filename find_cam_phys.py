#!/usr/bin/env python3
"""
find_cam_phys.py — Interactive camera rotation finder via physical RAM scan.

Phase 1: Double-read while STILL → keep f32 in [-180,180] that barely changed.
Then alternate:
  MOVE round  → keep addresses that changed with mouse movement
  STILL round → keep addresses that stayed stable
Until ≤ 10 candidates remain, then live watch.

Run: sudo python3 find_cam_phys.py
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

try:
    import numpy as np
except ImportError:
    sys.exit("[!] numpy required: pip install numpy")

RAM_SIZE     = vm_mem.RAM_SIZE
BELOW        = vm_mem.BELOW_4G_SIZE
CHUNK        = 64 * 1024 * 1024
STILL_THRESH = 0.15   # degrees — max change to count as "still"
MOVE_THRESH  = 1.0    # degrees — min change to count as "moved"

def gpa_to_flat(gpa):
    return gpa if gpa < BELOW else gpa - BELOW

def flat_to_gpa(fo):
    return fo if fo < BELOW else fo + 0x80000000

def read_f32(gpa):
    try:
        raw = vm_mem.read_phys(gpa_to_flat(gpa), 4)
        if raw:
            v, = struct.unpack('<f', raw)
            return v if math.isfinite(v) and abs(v) <= 180.0 else None
    except:
        pass
    return None

def wrap_delta(a, b):
    d = float(b) - float(a)
    if d >  180: d -= 360
    if d < -180: d += 360
    return abs(d)

print("=== Camera Rotation Finder — physical RAM, interactive still/move ===")
print(f"STILL={STILL_THRESH}°  MOVE={MOVE_THRESH}°\n")

# ── Phase 1: initial STILL scan (double-read) ─────────────────────────────────
print("Phase 1: INITIAL STILL SCAN")
print("Hold the mouse COMPLETELY STILL, then press Enter.")
input("→ ")

candidates = {}   # gpa (int) → last value (float)
fo = 0
t0 = time.time()
while fo < RAM_SIZE:
    if BELOW <= fo < 0x100000000:
        fo = 0x100000000
        continue
    size = min(CHUNK, RAM_SIZE - fo)
    if fo < BELOW and fo + size > BELOW:
        size = BELOW - fo
    flat = fo if fo < BELOW else fo - BELOW
    try:
        rA = vm_mem.read_phys(flat, size)
        rB = vm_mem.read_phys(flat, size)
    except:
        fo += size
        continue
    if rA and rB and len(rA) == size and len(rB) == size:
        with np.errstate(invalid='ignore', over='ignore'):
            A = np.frombuffer(rA, dtype=np.float32).astype(np.float64)
            B = np.frombuffer(rB, dtype=np.float32).astype(np.float64)
            in_range = np.isfinite(A) & (np.abs(A) <= 180.0) & np.isfinite(B) & (np.abs(B) <= 180.0)
            delta = np.abs(B - A)
            delta[delta > 180] = 360 - delta[delta > 180]
            mask = in_range & (delta < STILL_THRESH)
        for i in np.where(mask)[0]:
            gpa = flat_to_gpa(fo + int(i) * 4)
            candidates[gpa] = float(B[i])
    fo += size
    sys.stdout.write(f"\r  {fo*100//RAM_SIZE}%  {len(candidates):,} quiet candidates  {time.time()-t0:.0f}s")
    sys.stdout.flush()

print(f"\n[+] {len(candidates):,} quiet candidates after initial scan\n")

if not candidates:
    sys.exit("[!] No candidates. Make sure game is running and camera isn't swinging.")

# ── Interactive still/move rounds ─────────────────────────────────────────────
round_num = 1
while len(candidates) > 10:
    print(f"Round {round_num} — {len(candidates):,} candidates")

    if round_num % 2 == 1:
        # MOVE round — prune addresses that didn't change
        print("  Spin/look around with your mouse, then press Enter.")
        input("  → ")
        prev = dict(candidates)
        survivors = {}
        for gpa, old_v in prev.items():
            v = read_f32(gpa)
            if v is not None and wrap_delta(old_v, v) >= MOVE_THRESH:
                survivors[gpa] = v
        print(f"  {len(survivors):,} changed by ≥{MOVE_THRESH}°  (dropped {len(prev)-len(survivors):,})")
    else:
        # STILL round — prune addresses that changed while holding still
        print("  Hold the mouse COMPLETELY STILL, then press Enter.")
        input("  → ")
        prev = dict(candidates)
        # Double-read: must be stable across two rapid reads
        vals_a = {}
        for gpa in prev:
            v = read_f32(gpa)
            if v is not None:
                vals_a[gpa] = v
        vals_b = {}
        for gpa in vals_a:
            v = read_f32(gpa)
            if v is not None:
                vals_b[gpa] = v
        survivors = {}
        for gpa, v_b in vals_b.items():
            v_a = vals_a[gpa]
            if wrap_delta(v_a, v_b) < STILL_THRESH:
                survivors[gpa] = v_b
        print(f"  {len(survivors):,} stable  (dropped {len(prev)-len(survivors):,})")

    candidates = survivors
    round_num += 1
    print()

    if not candidates:
        print("[!] No survivors. Try: wider MOVE_THRESH or check camera is moving.")
        sys.exit(1)

# ── Final list ────────────────────────────────────────────────────────────────
print(f"\n[+] {len(candidates)} candidate(s):\n")
watch = sorted(candidates.keys())
for gpa in watch:
    v = candidates[gpa]
    print(f"  {hex(gpa):22s}  = {v:+.2f}°")

# ── Live watch with context (gpa-8 to gpa+12) ────────────────────────────────
print(f"\nLive watch — move camera freely — Ctrl+C to stop\n")
offsets = [-8, -4, 0, 4, 8, 12]
hdr = f"  {'GPA':22s}" + "".join(f"  {f'+{o}' if o>=0 else str(o):>7s}" for o in offsets)
print(hdr)
print("  " + "-" * (len(hdr) - 2))
for gpa in watch:
    print(f"  {hex(gpa):22s}")

try:
    while True:
        time.sleep(0.15)
        sys.stdout.write(f"\033[{len(watch)}F")
        for gpa in watch:
            row = f"  {hex(gpa):22s}"
            for off in offsets:
                v = read_f32(gpa + off)
                row += f"  {f'{v:+.1f}' if v is not None else 'N/A':>7s}"
            sys.stdout.write(row + "\n")
        sys.stdout.flush()
except KeyboardInterrupt:
    pass

# ── Save ──────────────────────────────────────────────────────────────────────
print("\n")
ans = input("Enter the PITCH GPA (hex): ").strip()
try:
    pitch_gpa = int(ans, 16)
    with open('/tmp/fortnite_pitch_gpa.txt', 'w') as f:
        f.write(hex(pitch_gpa) + '\n')
    print(f"[*] Saved pitch={hex(pitch_gpa)}")
except:
    pass

ans = input("Enter the YAW GPA (hex, or Enter to skip): ").strip()
if ans:
    try:
        yaw_gpa = int(ans, 16)
        with open('/tmp/fortnite_yaw_gpa.txt', 'w') as f:
            f.write(hex(yaw_gpa) + '\n')
        print(f"[*] Saved yaw={hex(yaw_gpa)}")
    except:
        pass
