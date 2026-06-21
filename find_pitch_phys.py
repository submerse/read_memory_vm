#!/usr/bin/env python3
"""
find_pitch_phys.py — Find camera pitch/yaw by raw physical RAM scan.

Three-phase calibration to aggressively eliminate false positives:
  Phase 1: Look UP  (~+85°)  — scan for f32 in [75, 90]
  Phase 2: Look DOWN (~-85°) — keep those now in [-90, -75]   (flip #1)
  Phase 3: Look UP  (~+85°)  — keep those still in  [75, 90]  (flip #2)
  Phase 4: Spin 360°          — keep those where value+N changes >100°

Run: sudo python3 find_pitch_phys.py
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

try:
    import numpy as np
    def find_in_chunk(raw, lo, hi):
        arr = np.frombuffer(raw, dtype=np.float32)
        idx = np.where((arr >= lo) & (arr <= hi))[0]
        return [(int(i)*4, float(arr[i])) for i in idx]
except ImportError:
    np = None
    def find_in_chunk(raw, lo, hi):
        hits = []
        n = len(raw)//4
        vals = struct.unpack_from(f'<{n}f', raw)
        for i, v in enumerate(vals):
            if lo <= v <= hi:
                hits.append((i*4, v))
        return hits

RAM_SIZE = vm_mem.RAM_SIZE
BELOW    = vm_mem.BELOW_4G_SIZE
CHUNK    = 64 * 1024 * 1024

def scan_range(lo, hi, label):
    print(f"[*] Scanning for f32 in [{lo}, {hi}] ({label})…")
    t0 = time.time()
    hits = {}
    fo = 0
    while fo < RAM_SIZE:
        if BELOW <= fo < 0x100000000:
            fo = 0x100000000
            continue
        size = min(CHUNK, RAM_SIZE - fo)
        if fo < BELOW and fo + size > BELOW:
            size = BELOW - fo
        flat = fo if fo < BELOW else fo - BELOW
        try:
            raw = vm_mem.read_phys(flat, size)
        except:
            fo += size
            continue
        if raw:
            for off, v in find_in_chunk(raw, lo, hi):
                hits[fo + off] = v
        fo += size
        sys.stdout.write(f"\r  {fo*100//RAM_SIZE}%  {len(hits):,} hits  {time.time()-t0:.0f}s")
        sys.stdout.flush()
    print()
    return hits

def read_f32(fo):
    flat = fo if fo < BELOW else fo - BELOW
    try:
        raw = vm_mem.read_phys(flat, 4)
        if raw:
            v, = struct.unpack('<f', raw)
            return v if math.isfinite(v) else None
    except:
        pass
    return None

def fmt(v):
    return f"{v:+.1f}" if v is not None else " N/A"

print("=== Camera Pitch/Yaw Physical Scanner (double-flip) ===\n")

# ── Phase 1: UP ──────────────────────────────────────────────────────────────
print("Phase 1: Look STRAIGHT UP at the sky (pitch ≈ +85°) and HOLD.")
input("Press Enter when ready…")
up = scan_range(75.0, 90.0, "UP")
print(f"[+] {len(up):,} addresses in [75, 90]\n")

# ── Phase 2: DOWN (flip #1) ──────────────────────────────────────────────────
print("Phase 2: Look STRAIGHT DOWN at the ground (pitch ≈ -85°) and HOLD.")
input("Press Enter when ready…")
flip1 = {}
for fo, up_val in up.items():
    v = read_f32(fo)
    if v is not None and -90.0 <= v <= -75.0:
        flip1[fo] = (up_val, v)
print(f"[+] {len(flip1):,} survived flip #1 (UP→DOWN)\n")

if not flip1:
    sys.exit("[!] Nothing survived flip #1. Make sure you looked fully down.")

# ── Phase 3: UP again (flip #2) ──────────────────────────────────────────────
print("Phase 3: Look STRAIGHT UP again (same as Phase 1).")
input("Press Enter when ready…")
flip2 = {}
for fo, (up_val, down_val) in flip1.items():
    v = read_f32(fo)
    if v is not None and 75.0 <= v <= 90.0:
        flip2[fo] = (up_val, down_val, v)
print(f"[+] {len(flip2)} survived flip #2 (DOWN→UP). These are real pitch candidates.")
for fo, (u, d, u2) in sorted(flip2.items()):
    gpa = fo if fo < BELOW else fo + 0x80000000
    print(f"  gpa={hex(gpa):20s}  up={u:+.1f}  down={d:+.1f}  up2={u2:+.1f}")

if not flip2:
    sys.exit("[!] Nothing survived double-flip. Game state changed too much between phases.")

# ── Phase 4: Spin test — find yaw offset ─────────────────────────────────────
SPIN_SECS   = 8.0
MIN_SWING   = 80.0   # yaw must sweep at least this many degrees during spin
YAW_OFFSETS = [4, 8, -4, 12, -8, 16, -12]  # offsets to check relative to pitch

print(f"\nPhase 4: Spin your camera 360° horizontally for {SPIN_SECS:.0f}s.")
print("Pitch should stay near 0° during this phase.")
input("Press Enter, then START spinning…")

# Track min/max for the pitch address AND for each candidate yaw offset
candidates = list(flip2.keys())
mins = {fo: {} for fo in candidates}
maxs = {fo: {} for fo in candidates}
for fo in candidates:
    for off in YAW_OFFSETS:
        v = read_f32(fo + off)
        mins[fo][off] = v
        maxs[fo][off] = v

start = time.time()
while time.time() - start < SPIN_SECS:
    remaining = SPIN_SECS - (time.time() - start)
    sys.stdout.write(f"\r  Spinning… {remaining:.1f}s left  ")
    sys.stdout.flush()
    for fo in candidates:
        for off in YAW_OFFSETS:
            v = read_f32(fo + off)
            if v is None:
                continue
            cur_min = mins[fo][off]
            cur_max = maxs[fo][off]
            if cur_min is None or v < cur_min:
                mins[fo][off] = v
            if cur_max is None or v > cur_max:
                maxs[fo][off] = v
    time.sleep(0.05)
print()

print(f"\n[*] Spin results (need ≥{MIN_SWING}° swing to be yaw):\n")
winners = []
for fo in candidates:
    gpa = fo if fo < BELOW else fo + 0x80000000
    best_off  = None
    best_swing = 0.0
    print(f"  gpa={hex(gpa)}:")
    for off in YAW_OFFSETS:
        lo = mins[fo][off]
        hi = maxs[fo][off]
        if lo is None or hi is None:
            continue
        swing = hi - lo
        flag = " ← YAW CANDIDATE" if swing >= MIN_SWING else ""
        print(f"    +{off:3d}:  [{lo:+.1f}, {hi:+.1f}]  swing={swing:.1f}°{flag}")
        if swing > best_swing:
            best_swing = swing
            best_off = off
    if best_swing >= MIN_SWING:
        winners.append((fo, best_off, best_swing))

print(f"\n[+] {len(winners)} candidate(s) with confirmed yaw offset:")
for fo, yaw_off, swing in winners:
    gpa      = fo if fo < BELOW else fo + 0x80000000
    yaw_gpa  = gpa + yaw_off
    print(f"  pitch_gpa={hex(gpa)}  yaw_gpa={hex(yaw_gpa)}  yaw_offset=+{yaw_off}  swing={swing:.1f}°")

if not winners:
    print("[!] No confirmed yaw. Either spin wasn't full 360° or offset isn't ±16 bytes.")
    print("    Showing all flip2 survivors for manual check — look for the biggest swing above.")
    sys.exit(1)

# ── Phase 5: Live watch of winners ────────────────────────────────────────────
print("\nPhase 5: Live watch. Move freely — Ctrl+C to confirm.\n")
print(f"  {'pitch_gpa':22s}  {'PITCH':>8s}  {'YAW':>8s}  (yaw offset shown)")
print("  " + "-" * 50)

rows = [(fo, yaw_off) for fo, yaw_off, _ in winners]
for fo, yaw_off in rows:
    gpa = fo if fo < BELOW else fo + 0x80000000
    p   = read_f32(fo)
    y   = read_f32(fo + yaw_off)
    print(f"  {hex(gpa):22s}  {fmt(p):>8s}  {fmt(y):>8s}  [yaw at +{yaw_off}]")

try:
    while True:
        time.sleep(0.15)
        sys.stdout.write(f"\033[{len(rows)}F")
        for fo, yaw_off in rows:
            gpa = fo if fo < BELOW else fo + 0x80000000
            p   = read_f32(fo)
            y   = read_f32(fo + yaw_off)
            sys.stdout.write(f"  {hex(gpa):22s}  {fmt(p):>8s}  {fmt(y):>8s}  [yaw at +{yaw_off}]\n")
        sys.stdout.flush()
except KeyboardInterrupt:
    pass

# ── Save ───────────────────────────────────────────────────────────────────────
if len(winners) >= 1:
    fo, yaw_off, _ = winners[0]
    gpa     = fo if fo < BELOW else fo + 0x80000000
    yaw_gpa = gpa + yaw_off
    with open('/tmp/fortnite_pitch_gpa.txt', 'w') as f:
        f.write(f"{hex(gpa)}\n")
    with open('/tmp/fortnite_yaw_gpa.txt', 'w') as f:
        f.write(f"{hex(yaw_gpa)}\n")
    print(f"\n[*] Saved pitch={hex(gpa)},  yaw={hex(yaw_gpa)}")
    if len(winners) > 1:
        print(f"    ({len(winners)-1} other candidate(s) — verify by eye in the live watch above)")
