#!/usr/bin/env python3
"""
find_yaw_phys.py — Find camera yaw by triple-read monotonicity filter.

Reads each chunk THREE times in quick succession while user spins.
Only keeps addresses where all three reads show a CONSISTENT direction of change
(A < B < C or A > B > C). Random memory writes are non-monotonic and get
filtered out. Real yaw during a spin is strictly monotonic.

Run: sudo python3 find_yaw_phys.py
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

try:
    import numpy as np
except ImportError:
    sys.exit("[!] numpy required: pip install numpy")

RAM_SIZE = vm_mem.RAM_SIZE
BELOW    = vm_mem.BELOW_4G_SIZE
CHUNK    = 64 * 1024 * 1024

MIN_PER_READ = 2.0   # minimum degrees change per read (~100ms window)
MAX_PER_READ = 80.0  # maximum (avoids jumps from memory writes)

def read_f32(gpa):
    flat = gpa if gpa < BELOW else gpa - BELOW
    try:
        raw = vm_mem.read_phys(flat, 4)
        if raw:
            v, = struct.unpack('<f', raw)
            return v if math.isfinite(v) else None
    except: pass
    return None

def fmt(v):
    return f"{v:+.1f}" if v is not None else " N/A"

def wrap(d):
    """Wrap a delta into (-180, 180]."""
    return np.where(d > 180.0, d - 360.0, np.where(d < -180.0, d + 360.0, d))

def triple_scan(fo_start, fo_end, label):
    out = {}
    fo = fo_start
    t0 = time.time()
    while fo < fo_end:
        if BELOW <= fo < 0x100000000:
            fo = 0x100000000
            if fo >= fo_end: break
            continue
        size = min(CHUNK, fo_end - fo)
        if fo < BELOW and fo + size > BELOW:
            size = BELOW - fo
        flat = fo if fo < BELOW else fo - BELOW
        try:
            rA = vm_mem.read_phys(flat, size)
            rB = vm_mem.read_phys(flat, size)
            rC = vm_mem.read_phys(flat, size)
        except:
            fo += size
            continue
        if rA and rB and rC and len(rA) == len(rB) == len(rC) == size:
            A = np.frombuffer(rA, dtype=np.float32).astype(np.float64)
            B = np.frombuffer(rB, dtype=np.float32).astype(np.float64)
            C = np.frombuffer(rC, dtype=np.float32).astype(np.float64)
            valid = (np.isfinite(A) & (np.abs(A) <= 180.0) &
                     np.isfinite(B) & (np.abs(B) <= 180.0) &
                     np.isfinite(C) & (np.abs(C) <= 180.0))
            dAB = wrap(B - A)
            dBC = wrap(C - B)
            # monotonic: both deltas same non-zero sign
            mono = (np.sign(dAB) == np.sign(dBC)) & (np.sign(dAB) != 0)
            # consistent magnitude per read
            ok = (np.abs(dAB) >= MIN_PER_READ) & (np.abs(dAB) <= MAX_PER_READ) & \
                 (np.abs(dBC) >= MIN_PER_READ) & (np.abs(dBC) <= MAX_PER_READ)
            mask = valid & mono & ok
            for i in np.where(mask)[0]:
                out[fo + int(i) * 4] = (float(A[i]), float(B[i]), float(C[i]))
        fo += size
        pct = (fo - fo_start) * 100 // max(fo_end - fo_start, 1)
        sys.stdout.write(f"\r  {label} {pct}%  candidates={len(out)}  {time.time()-t0:.0f}s")
        sys.stdout.flush()
    print()
    return out

print("=== Camera Yaw Physical Scanner (triple-read monotonicity) ===\n")
print("Reads each chunk 3× while you spin. Only addresses where all three")
print("reads change in the SAME direction survive (A→B→C monotonic).")
print("Random memory writes are eliminated because they're non-monotonic.\n")
print(f"Min change per read: {MIN_PER_READ}°  Max: {MAX_PER_READ}°")
print("Spin at a STEADY PACE (~0.5-1 rotation/sec) for the entire scan.\n")

# Stage 1: kernel pool (first 2 GB, ~10s × 3 reads = ~30s)
print("STAGE 1: Kernel pool (first 2 GB) — ~30s")
print("Start spinning NOW.")
input("Press Enter then KEEP SPINNING…\n")
cands = triple_scan(0, BELOW, "Stage1")
print(f"[+] Stage 1: {len(cands)} candidates\n")

# Stage 2: heap (rest of RAM, ~90s)
if input("Run Stage 2 (rest of RAM, ~90s)? [Y/n] ").strip().lower() != 'n':
    print("KEEP SPINNING (or restart spin).")
    input("Press Enter…\n")
    cands2 = triple_scan(0x100000000, RAM_SIZE, "Stage2")
    cands.update(cands2)
    print(f"[+] Total: {len(cands)} candidates\n")

if not cands:
    sys.exit("[!] No candidates. Spin faster and more steadily, then retry.")

# Convert to GPA
results = {(fo if fo < BELOW else fo + 0x80000000): vals for fo, vals in cands.items()}

print("Candidates:")
for gpa, (a, b, c) in sorted(results.items()):
    dAB = b - a
    if dAB >  180: dAB -= 360
    if dAB < -180: dAB += 360
    dBC = c - b
    if dBC >  180: dBC -= 360
    if dBC < -180: dBC += 360
    print(f"  gpa={hex(gpa):22s}  A={a:+.1f}  B={b:+.1f}  C={c:+.1f}  Δ={dAB:+.1f}/{dBC:+.1f}°")

# Live watch
watch = sorted(results.keys())
if not watch:
    sys.exit()

print(f"\nLive watch — spin to confirm — Ctrl+C to stop\n")
print(f"  {'GPA':22s}  {'VALUE':>8s}")
print("  " + "-" * 35)
for gpa in watch:
    print(f"  {hex(gpa):22s}  {fmt(read_f32(gpa)):>8s}")
try:
    while True:
        time.sleep(0.12)
        sys.stdout.write(f"\033[{len(watch)}F")
        for gpa in watch:
            sys.stdout.write(f"  {hex(gpa):22s}  {fmt(read_f32(gpa)):>8s}\n")
        sys.stdout.flush()
except KeyboardInterrupt:
    pass

print()
if len(watch) == 1:
    yaw_gpa = watch[0]
else:
    ans = input("Which GPA is yaw? Enter hex: ").strip()
    try: yaw_gpa = int(ans, 16)
    except: sys.exit()

with open('/tmp/fortnite_yaw_gpa.txt', 'w') as f:
    f.write(f"{hex(yaw_gpa)}\n")
print(f"[*] Saved yaw_gpa={hex(yaw_gpa)}")
