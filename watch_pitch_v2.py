#!/usr/bin/env python3
"""Watch the most promising pitch candidates from pitch_scan_v4.py output."""
import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.read().strip(), 16)
print(f"CR3={hex(CR3)}\n")

# Top f64 candidates from pitch_scan_v4.py
# real pitch = changes with up/down, [+8] = yaw changes with left/right
CANDIDATES = [
    0x672fc7ef6248,   # -89.9°, [+8]=-119.8 (most promising — pitch+yaw?)
    0x67388e6b8be8,   # -89.9°
    0x673a0e6b8be8,   # -89.9°
    0x6706deb4f9e8,   # -82.8°
    0x672fdeb4f9e8,   # -82.8°
]

def rf64(va):
    d = vm_mem.read_virt(CR3, va, 8)
    if not d: return None
    v, = struct.unpack('<d', d)
    return v if math.isfinite(v) else None

fmt = lambda v: f"{v:+10.3f}" if v is not None else "      None"

print("Move up/down → [+0] should change")
print("Move left/right → [+8] should change")
print("Ctrl+C when confirmed\n")
print(f"  {'VA':24s}  {'[+0] pitch':>12s}  {'[+8] yaw?':>12s}  {'[+16]':>12s}")
print("  " + "-" * 66)

try:
    while True:
        for va in CANDIDATES:
            v0  = rf64(va)
            v8  = rf64(va + 8)
            v16 = rf64(va + 16)
            print(f"  {hex(va):24s}  {fmt(v0)}  {fmt(v8)}  {fmt(v16)}")
        print()
        time.sleep(0.2)
except KeyboardInterrupt:
    pass

print("\nPitch VA (hex): ", end='', flush=True)
ans = input().strip()
if ans:
    va = int(ans, 16)
    with open('/tmp/fortnite_pitch_va.txt', 'w') as f: f.write(hex(va))
    print(f"Saved pitch → {hex(va)}")
    v8 = rf64(va + 8)
    if v8 is not None and abs(v8) <= 360:
        with open('/tmp/fortnite_yaw_va.txt', 'w') as f: f.write(hex(va + 8))
        print(f"Saved yaw  → {hex(va + 8)}")
