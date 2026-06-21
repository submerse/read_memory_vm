#!/usr/bin/env python3
"""Quick sanity check: CR3 health, mapped region readability, RotationInput hunt."""
import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.read().strip(), 16)

MODULE_BASE = 0x7ffca0c00000

print(f"CR3 = {hex(CR3)}")
print()

# ── 1. Module MZ check ────────────────────────────────────────────────────────
mz = vm_mem.read_virt(CR3, MODULE_BASE, 4)
if mz and mz[:2] == b'MZ':
    print(f"[PASS] MZ at {hex(MODULE_BASE)} = {mz.hex()}")
else:
    print(f"[FAIL] Module base unreadable — CR3 wrong or game not running")
    sys.exit()

# ── 2. Spot-read each large mapped region ─────────────────────────────────────
print()
print("Spot-reading mapped regions:")
REGIONS = [
    (0x7ffc42a00000, 134),
    (0x7ffc4b600000,  30),
    (0x7ffca6600000,  42),
    (0x7ffca3800000,  22),
    (0x7ffca2200000,  14),
    (0x7ffc97800000,  14),
    (0x7ff587200000,  14),
    (0x7ffc9f400000,  10),
    (0x7ffca0400000,  10),
]
for base, mb in REGIONS:
    d = vm_mem.read_virt(CR3, base, 8)
    if d:
        print(f"  {hex(base):22s} +{mb:3d}MB  readable  first8={d.hex()}")
    else:
        print(f"  {hex(base):22s} +{mb:3d}MB  UNREADABLE")

# ── 3. Hunt for RotationInput in 0x7ffc... range ─────────────────────────────
# RotationInput oscillates ±3° when mouse moves, resets to 0 when still.
# Scan a few of the smaller regions for changing f32 values.
print()
print("Hunting RotationInput — move mouse continuously for 5 seconds…")
time.sleep(1)

# Sample 1
cands = {}
CHECK_REGIONS = [
    (0x7ffc42a00000, 134 * 1024 * 1024),
    (0x7ffc4b600000,  30 * 1024 * 1024),
    (0x7ffca6600000,  42 * 1024 * 1024),
]
STRIDE = 0x1000  # 4KB stride — fast survey
for base, size in CHECK_REGIONS:
    for off in range(0, size, STRIDE):
        va = base + off
        d = vm_mem.read_virt(CR3, va, 4)
        if d is None: continue
        v, = struct.unpack('<f', d)
        if math.isfinite(v) and 0.1 < abs(v) < 5.0:
            cands[va] = v

print(f"  {len(cands)} f32 in (0.1, 5.0)° at stride 4KB — taking snapshot A…")
snap_a = {va: v for va, v in cands.items()}
time.sleep(4)  # user moves mouse

# Sample 2
changed = {}
for va, v_a in snap_a.items():
    d = vm_mem.read_virt(CR3, va, 4)
    if d is None: continue
    v_b, = struct.unpack('<f', d)
    if math.isfinite(v_b) and abs(v_b - v_a) > 0.5:
        changed[va] = (v_a, v_b)

print(f"  {len(changed)} changed >0.5° while moving:")
for va, (a, b) in sorted(changed.items())[:20]:
    print(f"    {hex(va):22s}  {a:+.3f} → {b:+.3f}  (Δ={b-a:+.3f})")

if not changed:
    print("  None changed — either mouse not moved, or RotationInput not in these regions")
    print()
    print("CONCLUSION: CR3 may be for a different process than expected.")
    print(f"  Try the other CR3s found by find_cr3_v2.py:")
    print(f"    0x2fdc20000  (density=3,  also had MZ)")
    print(f"    0x41ff76000  (density=4,  also had MZ)")
