#!/usr/bin/env python3
"""Watch the 4 most promising pitch candidates — look up/down to identify."""
import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.read().strip(), 16)

CANDS = [
    0x7ff70d19e3c0,   # pitch=83.52, [+4]=-0.30 (best — clean, yaw neighbor)
    0x7ff708dafb10,   # pitch=82.44, clean
    0x7ff70d1a9f30,   # pitch=81.86, clean
    0x7ff708db1468,   # pitch=72.33, messy neighbor
]

def rf32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if not d: return float('nan')
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else float('nan')

print(f"CR3 = {hex(CR3)}")
print("Look UP and DOWN. Pitch should change with camera. Ctrl+C when identified.\n")
print(f"{'VA':24s}  {'[+0]':>10s}  {'[+4]':>10s}  {'[+8]':>10s}")
print("-" * 60)

try:
    while True:
        for va in CANDS:
            v0 = rf32(va)
            v4 = rf32(va + 4)
            v8 = rf32(va + 8)
            print(f"  {hex(va):22s}  {v0:+10.3f}  {v4:+10.3f}  {v8:+10.3f}")
        print()
        time.sleep(0.3)
except KeyboardInterrupt:
    pass

print("\nEnter the pitch VA (hex): ", end='', flush=True)
ans = input().strip()
if ans:
    va = int(ans, 16)
    with open('/tmp/fortnite_pitch_gpa.txt', 'w') as f: f.write(hex(va))
    # Check if +4 looks like yaw
    yaw = rf32(va + 4)
    if abs(yaw) <= 360:
        with open('/tmp/fortnite_yaw_gpa.txt', 'w') as f: f.write(hex(va + 4))
        print(f"pitch_va = {hex(va)},  yaw_va = {hex(va+4)}  (saved)")
    else:
        print(f"pitch_va = {hex(va)}  (saved, yaw not adjacent)")
