#!/usr/bin/env python3
"""
watch_pitch.py — Clean live watch for pitch/yaw GPA candidates.

Shows pitch and yaw (at +4) for a fixed list of candidate GPAs,
updating every 0.15s. Spin and look around to confirm which one
accurately tracks the camera.

Edit CANDIDATES list to match your output, then:
  sudo python3 watch_pitch.py
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

BELOW = vm_mem.BELOW_4G_SIZE

# Best candidates from the physical scan — all showed ≈+86° up, yaw≈0.7
# Grouped: first entry in each group is the one showing highest pitch value
CANDIDATES = [
    0x4707de97c,   # +86.2 when up — best pitch reading
    0x4deb797c,    # +86.2 when up — duplicate?
    0x2f9c1297c,   # +86.2 when up — another copy
    0x4707de61c,   # +79.6 — lower, might be buffered/interpolated
    0x4deb761c,    # +79.3
]

def read_f32(gpa):
    flat = gpa if gpa < BELOW else gpa - BELOW
    try:
        raw = vm_mem.read_phys(flat, 4)
        if raw:
            v, = struct.unpack('<f', raw)
            return v if math.isfinite(v) else None
    except: pass
    return None

print("Watching pitch/yaw candidates. Move camera freely — Ctrl+C to stop.\n")
print(f"{'GPA':22s}  {'PITCH':>8s}  {'YAW':>8s}  {'ROLL':>8s}")
print("-" * 60)

def read_row(gpa):
    p = read_f32(gpa)
    y = read_f32(gpa + 4)
    r = read_f32(gpa + 8)
    ps = f"{p:+.1f}" if p is not None else "  N/A"
    ys = f"{y:+.1f}" if y is not None else "  N/A"
    rs = f"{r:+.1f}" if r is not None else "  N/A"
    return f"  {hex(gpa):20s}  {ps:>8s}  {ys:>8s}  {rs:>8s}"

# Print initial rows so cursor is in the right place
for gpa in CANDIDATES:
    print(read_row(gpa))

try:
    while True:
        time.sleep(0.15)
        # Move cursor up N rows and overwrite
        sys.stdout.write(f"\033[{len(CANDIDATES)}F")
        for gpa in CANDIDATES:
            sys.stdout.write(read_row(gpa) + "\n")
        sys.stdout.flush()
except KeyboardInterrupt:
    pass

print("\n\nDone. The candidate where pitch tracks your view AND yaw tracks")
print("horizontal rotation is the camera FRotator address.")
print("\nUpdate /tmp/fortnite_pitch_gpa.txt with the confirmed GPA.")
