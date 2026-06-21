#!/usr/bin/env python3
"""
yaw_scan_v2.py — Find world-space yaw by spinning PAST the ±70° aim-offset cap.

Strategy:
  Phase 1: Snapshot all f32 in scan range while still.
  Phase 2: Spin LEFT until aim-offset (eaa54) caps at ~70°, then keep spinning
           another 3s so you've turned >90° total.
  Phase 3: Re-snapshot. Find values that changed by >90°.
           (eaa54 can only change ~70° so it gets filtered out.)
  Phase 4: Still filter — evict constants that happened to jump once.
  Phase 5: Spin RIGHT past 90°. Survivors must change again.
  Live watch survivors.
"""
import struct, sys, os, math, time, zlib
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.readline().strip(), 16)
print(f"[+] CR3 = {hex(CR3)}")

PITCH_VA     = 0x7ff4372eab18
AIM_YAW_VA   = 0x7ff4372eaa54   # aim offset, caps ±70° — NOT world yaw
SCAN_START   = 0x7ff000000000
SCAN_END     = 0x7ff600000000
PAGE         = 0x1000
MIN_DELTA    = 91.0   # must change more than aim-offset cap to qualify
STILL_THRESH = 0.5

def rf32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if d is None: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

def fmt(v): return f"{v:+9.3f}" if v is not None else "      N/A"

def wrap_delta(a, b):
    d = abs(b - a)
    return 360.0 - d if d > 180.0 else d

def verify():
    p  = rf32(PITCH_VA)
    ao = rf32(AIM_YAW_VA)
    return f"pitch={fmt(p)}°  aim_yaw={fmt(ao)}°"

print(f"[*] Aim-offset VA (capped ±70°): {hex(AIM_YAW_VA)}")
print(f"    Scan: {hex(SCAN_START)}–{hex(SCAN_END)}\n")

# ── Phase 1: still snapshot ────────────────────────────────────────────────────
print(f"Phase 1 — Hold STILL  ({verify()})")
input("  Press Enter when ready… ")
print("  Snapshotting… ", end='', flush=True)
t0 = time.time()
snap1 = {}
n = (SCAN_END - SCAN_START) // PAGE
done = 0
for pva in range(SCAN_START, SCAN_END, PAGE):
    raw = vm_mem.read_virt(CR3, pva, PAGE)
    done += 1
    if raw is not None:
        for off in range(0, len(raw)-3, 4):
            v, = struct.unpack_from('<f', raw, off)
            if math.isfinite(v) and abs(v) <= 360.0:
                snap1[pva+off] = v
    if done % 80000 == 0:
        sys.stdout.write(f"\r  Snapshotting… {done*100//n}%  ")
        sys.stdout.flush()
print(f"\r  Phase 1 done: {len(snap1):,} f32 in [-360,360]  ({time.time()-t0:.0f}s)")

# ── Phase 2: spin LEFT past 90° ───────────────────────────────────────────────
print()
print(f"Phase 2 — SPIN LEFT CONTINUOUSLY.")
print(f"  Watch aim-offset cap out at ~70° then KEEP SPINNING for 3 more seconds.")
print(f"  Total: ~5s of spinning left (aim-offset will lock but real yaw keeps climbing).")
print()
for i in range(5, 0, -1):
    ao = rf32(AIM_YAW_VA)
    sys.stdout.write(f"\r  Start spinning in {i}s…  aim_yaw={fmt(ao)}°  ")
    sys.stdout.flush()
    time.sleep(1)
print(f"\r  SPIN LEFT NOW!                                    ")

t_spin_start = time.time()
while time.time() - t_spin_start < 6:
    ao = rf32(AIM_YAW_VA)
    p  = rf32(PITCH_VA)
    sys.stdout.write(f"\r  Spinning… {time.time()-t_spin_start:.1f}s  aim_yaw={fmt(ao)}°  pitch={fmt(p)}°  (keep going past cap!)  ")
    sys.stdout.flush()
    time.sleep(0.1)
print()

print("  Re-snapshotting… ", end='', flush=True)
snap2 = {}
done = 0
for pva in range(SCAN_START, SCAN_END, PAGE):
    raw = vm_mem.read_virt(CR3, pva, PAGE)
    done += 1
    if raw is not None:
        for off in range(0, len(raw)-3, 4):
            va = pva+off
            if va not in snap1: continue
            v, = struct.unpack_from('<f', raw, off)
            if math.isfinite(v) and abs(v) <= 360.0:
                snap2[va] = v
    if done % 80000 == 0:
        sys.stdout.write(f"\r  Re-snapshotting… {done*100//n}%  ")
        sys.stdout.flush()

# Filter: changed by more than MIN_DELTA (>90°), ruling out aim-offset clones
big_movers = {}
for va in snap1:
    if va not in snap2: continue
    d = wrap_delta(snap1[va], snap2[va])
    if d >= MIN_DELTA:
        big_movers[va] = snap2[va]

print(f"\r  Phase 2 done: {len(big_movers):,} changed >90°  (aim-offset at {hex(AIM_YAW_VA)} filtered)")
print(f"  Aim-offset now: {fmt(rf32(AIM_YAW_VA))}°  (should be ~70°, capped)")
print(f"  Pitch: {fmt(rf32(PITCH_VA))}°\n")

if not big_movers:
    print("[!] 0 candidates. Ensure Fortnite was focused and you spun far enough left.")
    sys.exit()

# ── Phase 3: still filter ─────────────────────────────────────────────────────
print("Phase 3 — HOLD STILL (5s). Evicting constants that jumped during spin.")
snap_s = {va: rf32(va) for va in big_movers}
time.sleep(5)
still_kept = {}
for va, v_a in snap_s.items():
    v_b = rf32(va)
    if v_b is None or v_a is None: continue
    if wrap_delta(v_a, v_b) < STILL_THRESH:
        still_kept[va] = v_b
print(f"  → {len(still_kept):,} stable  (dropped {len(big_movers)-len(still_kept):,})")
if not still_kept:
    sys.exit("[!] 0 survivors after still filter.")

# ── Phase 4: spin RIGHT past 90° ──────────────────────────────────────────────
print()
print("Phase 4 — SPIN RIGHT past 90° (back and then past original direction).")
for i in range(3, 0, -1):
    sys.stdout.write(f"\r  Start spinning RIGHT in {i}s…  ")
    sys.stdout.flush()
    time.sleep(1)
print(f"\r  SPIN RIGHT NOW!                    ")

snap_before_right = {va: rf32(va) for va in still_kept}
t_spin_start = time.time()
while time.time() - t_spin_start < 6:
    ao = rf32(AIM_YAW_VA)
    sys.stdout.write(f"\r  Spinning RIGHT… {time.time()-t_spin_start:.1f}s  aim_yaw={fmt(ao)}°  (go past the -70° cap too!)  ")
    sys.stdout.flush()
    time.sleep(0.1)
print()

snap_after_right = {va: rf32(va) for va in still_kept}
right_kept = {}
for va in still_kept:
    a = snap_before_right.get(va)
    b = snap_after_right.get(va)
    if a is None or b is None: continue
    if wrap_delta(a, b) >= MIN_DELTA:
        right_kept[va] = b

print(f"  → {len(right_kept):,} changed >90° rightward")

candidates = right_kept if right_kept else still_kept
print(f"\n{'='*62}")
print(f"[*] {len(candidates)} WORLD YAW CANDIDATE(S):")
for va in sorted(candidates, key=lambda x: abs(x - PITCH_VA)):
    dist = (va - PITCH_VA)
    print(f"  {hex(va):22s}  = {candidates[va]:+.3f}°  (pitch{dist:+d}  = pitch{dist/4:+.0f}×4B)")
print('='*62)

# ── Live watch ────────────────────────────────────────────────────────────────
print("\n[WATCH] Spin left/right. True yaw keeps climbing past ±90°. Ctrl+C when done.\n")
sep = "─"*72
try:
    while True:
        time.sleep(0.12)
        print(sep)
        print(f"  PITCH    {hex(PITCH_VA):22s}  {fmt(rf32(PITCH_VA))}°")
        print(f"  AIM_YAW  {hex(AIM_YAW_VA):22s}  {fmt(rf32(AIM_YAW_VA))}°  (capped ±70°)")
        for va in sorted(candidates, key=lambda x: abs(x - PITCH_VA)):
            v   = rf32(va)
            vm4 = rf32(va-4)
            vp4 = rf32(va+4)
            dist = va - PITCH_VA
            print(f"  CAND     {hex(va):22s}  {fmt(v)}°  [-4]={fmt(vm4)} [+4]={fmt(vp4)}  (pitch{dist:+d}B)")
except KeyboardInterrupt:
    pass

print("\n")
ans = input("World yaw VA (hex, or blank to skip): ").strip()
if ans:
    try:
        y = int(ans, 16)
        with open('/tmp/fortnite_yaw_gpa.txt', 'w') as f: f.write(hex(y))
        yv = rf32(y)
        dist = y - PITCH_VA
        print(f"[*] CONFIRMED yaw_va={hex(y)}  value={fmt(yv)}°  (pitch{dist:+d}B)")
    except:
        print("[!] invalid hex")
