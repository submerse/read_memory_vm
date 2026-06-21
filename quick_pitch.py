#!/usr/bin/env python3
"""Quick check: is yesterday's pitch VA still valid? Live readout."""
import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.read().strip(), 16)

PITCH_VA   = 0x7ff4372eab18
AIM_YAW_VA = 0x7ff4372eaa54

def rf32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if d is None: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) and abs(v) < 1e6 else None

print(f"CR3        = {hex(CR3)}")
print(f"pitch_va   = {hex(PITCH_VA)}")
print(f"aim_yaw_va = {hex(AIM_YAW_VA)}")
print()

p = rf32(PITCH_VA)
if p is None:
    print("[FAIL] pitch_va unreadable — game restarted, need to re-run pitch_scan.py")
    sys.exit()

print(f"[OK] pitch = {p:+.3f}°  (expect -88 to +88)")
print("Live watch — look up/down to confirm, Ctrl+C to stop\n")

try:
    while True:
        p = rf32(PITCH_VA)
        y = rf32(AIM_YAW_VA)
        r = rf32(PITCH_VA + 8)
        sys.stdout.write(
            f"\r  pitch={p:+7.3f}°  aim_yaw={y:+7.3f}°  roll={r:+7.3f}°   "
        )
        sys.stdout.flush()
        time.sleep(0.1)
except KeyboardInterrupt:
    pass
print()
