#!/usr/bin/env python3
"""quickwatch.py — Instantly watch a hardcoded GPA. Edit GPAS as needed."""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

BELOW = vm_mem.BELOW_4G_SIZE

# The one candidate that showed a plausible value in the previous run
GPAS = [0x474666c54]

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

print("Watching GPAs — move camera freely — Ctrl+C to stop\n")
print(f"  {'GPA':22s}  {'VALUE':>8s}")
print("  " + "-" * 35)
for gpa in GPAS:
    print(f"  {hex(gpa):22s}  {fmt(read_f32(gpa)):>8s}")
try:
    while True:
        time.sleep(0.1)
        sys.stdout.write(f"\033[{len(GPAS)}F")
        for gpa in GPAS:
            sys.stdout.write(f"  {hex(gpa):22s}  {fmt(read_f32(gpa)):>8s}\n")
        sys.stdout.flush()
except KeyboardInterrupt:
    pass
