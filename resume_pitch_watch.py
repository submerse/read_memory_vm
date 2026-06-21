#!/usr/bin/env python3
"""
resume_pitch_watch.py — Watch the pitch/yaw candidates from the crashed run.

GPAs extracted from the last crashed find_pitch_phys.py output.
Shows pitch and yaw (+4) live. Move camera to confirm which tracks.

Run: sudo python3 resume_pitch_watch.py
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

BELOW = vm_mem.BELOW_4G_SIZE

# All unique candidates that appeared in the crashed run's spin output
CANDIDATES = [
    0x2154f11b4,
    0x2154f11f4,
    0x2979fc2b4,
    0x398e232b4,
    0x1ee825d34,
    0x472376758,
    0x473d96758,
    0x472376b18,
    0x473d96b18,
    0x0d96ffb8,
    0x38275a6b8,
    0x36650e2b0,
    0x3fb12173c,
    0x3fd0e873c,
    0x3e3728554,
    0x2808c46ac,
    0x2808c470c,
]

def read_f32(gpa):
    flat = gpa if gpa < BELOW else gpa - BELOW
    try:
        raw = vm_mem.read_phys(flat, 4)
        if raw:
            v, = struct.unpack('<f', raw)
            return v if math.isfinite(v) else None
    except:
        pass
    return None

def fmt(v):
    return f"{v:+7.1f}" if v is not None else "   N/A "

# Filter out already-dead addresses before showing
print("[*] Checking which addresses are still alive…")
alive = []
for gpa in CANDIDATES:
    v = read_f32(gpa)
    if v is not None and -180.0 <= v <= 180.0:
        alive.append(gpa)
        print(f"  ALIVE  {hex(gpa):22s} = {v:+.1f}")
    else:
        print(f"  dead   {hex(gpa):22s} = {v}")

if not alive:
    sys.exit("\n[!] All addresses are dead — game session ended. Re-run find_pitch_phys.py.")

print(f"\n[*] Watching {len(alive)} live candidates. Move camera — Ctrl+C to stop.\n")
print(f"  {'GPA':22s}  {'PITCH':>8s}  {'YAW(+4)':>8s}  {'YAW(+8)':>8s}")
print("  " + "-" * 58)

for gpa in alive:
    p  = read_f32(gpa)
    y4 = read_f32(gpa + 4)
    y8 = read_f32(gpa + 8)
    print(f"  {hex(gpa):22s}  {fmt(p)}  {fmt(y4)}  {fmt(y8)}")

try:
    while True:
        time.sleep(0.12)
        sys.stdout.write(f"\033[{len(alive)}F")
        for gpa in alive:
            p  = read_f32(gpa)
            y4 = read_f32(gpa + 4)
            y8 = read_f32(gpa + 8)
            sys.stdout.write(f"  {hex(gpa):22s}  {fmt(p)}  {fmt(y4)}  {fmt(y8)}\n")
        sys.stdout.flush()
except KeyboardInterrupt:
    pass

print("\n\nWhich GPA had pitch tracking up/down AND yaw tracking left/right?")
ans = input("Enter the pitch GPA (hex, e.g. 0x2154f11b4): ").strip()
if ans:
    yaw_off_s = input("Yaw at +4 or +8? Enter offset (4 or 8): ").strip()
    yaw_off = int(yaw_off_s)
    pitch_gpa = int(ans, 16)
    yaw_gpa   = pitch_gpa + yaw_off
    with open('/tmp/fortnite_pitch_gpa.txt', 'w') as f:
        f.write(f"{hex(pitch_gpa)}\n")
    with open('/tmp/fortnite_yaw_gpa.txt', 'w') as f:
        f.write(f"{hex(yaw_gpa)}\n")
    print(f"[*] Saved pitch={hex(pitch_gpa)},  yaw={hex(yaw_gpa)}")
