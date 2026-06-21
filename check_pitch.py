#!/usr/bin/env python3
"""Quick live watch of confirmed pitch + candidate yaw."""
import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.readline().strip(), 16)

PITCH_VA = 0x7ff4372eab18
YAW_VA   = 0x7ff4372eaa54   # 0xC4 before pitch, user confirmed candidate

def rf32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if d is None: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

def fmt(v): return f"{v:+8.3f}" if v is not None else "     N/A"

# Save both
with open('/tmp/fortnite_pitch_gpa.txt', 'w') as f: f.write(hex(PITCH_VA))
with open('/tmp/fortnite_yaw_gpa.txt',   'w') as f: f.write(hex(YAW_VA))

print(f"[*] pitch_va = {hex(PITCH_VA)}")
print(f"[*] yaw_va   = {hex(YAW_VA)}  (pitch - 0x{PITCH_VA - YAW_VA:X})")
print()
print("Live watch — move camera to confirm.")
print("  YAW  should track LEFT/RIGHT continuously (not reset to 0)")
print("  PITCH should track UP/DOWN")
print("  Ctrl+C to stop\n")
print(f"  {'':4}  {'VA':22}  {'value':>10}  {'roll/ctx':>10}")
print("  " + "─"*52)

try:
    while True:
        time.sleep(0.1)
        p   = rf32(PITCH_VA)
        r   = rf32(PITCH_VA + 8)
        y   = rf32(YAW_VA)
        # also check yaw+4 and yaw-4 for FRotator context
        ym4 = rf32(YAW_VA - 4)
        yp4 = rf32(YAW_VA + 4)
        sys.stdout.write(
            f"\r  PITCH {hex(PITCH_VA):22}  {fmt(p)}°  roll+8={fmt(r)}°   "
            f"  YAW   {hex(YAW_VA):22}  {fmt(y)}°  [-4]={fmt(ym4)} [+4]={fmt(yp4)}   "
        )
        sys.stdout.flush()
except KeyboardInterrupt:
    pass

print("\n\n[*] Saved:")
print(f"    /tmp/fortnite_pitch_gpa.txt = {hex(PITCH_VA)}")
print(f"    /tmp/fortnite_yaw_gpa.txt   = {hex(YAW_VA)}")
