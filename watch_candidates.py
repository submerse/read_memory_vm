#!/usr/bin/env python3
"""
watch_candidates.py — Live-watch a list of VA candidates and print changes.
Move mouse left/right to confirm which address tracks camera yaw.

Usage: sudo python3 watch_candidates.py
"""
import sys, struct, math, time
sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem

vm_mem.auto_detect()

CR3_FILE = '/tmp/fortnite_cr3.txt'
try:
    with open(CR3_FILE) as f:
        CR3 = int(f.readline().strip(), 16)
    print(f"[+] CR3={hex(CR3)}")
except Exception:
    sys.exit("[!] Run find_real_cr3.py first")

import os
CAND_FILE = '/tmp/cam_right_survivors.txt'
CANDIDATES = []
if os.path.exists(CAND_FILE):
    with open(CAND_FILE) as f:
        for line in f:
            parts = line.strip().split(',')
            if parts:
                try:
                    CANDIDATES.append(int(parts[0], 16))
                except ValueError:
                    pass
    print(f"[+] Loaded {len(CANDIDATES)} candidates from {CAND_FILE}")
else:
    # Survivors from cam_yaw_scan.py run 2026-06-20
    CANDIDATES = [
        0x7fe8f6cd2220,
        0x7fe8f6cd2224,
        0x7fe977762cdc,
        0x7fec769a1dec,
        0x7fec7766a6d4,
        0x7fec7766aeb4,
        0x7fed773bf5e4,
    ]
    print(f"[!] {CAND_FILE} not found, using hardcoded fallback")

# These are watched continuously every tick (not just on change)
# Most likely yaw candidates — had valid yaw-range values (-69.8°) that changed between sessions
ALWAYS_SHOW = [
    0x7fec7766a6d4,
    0x7fec7766aeb4,
]

def read_f32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if d is None:
        return None
    v, = struct.unpack('<f', d)
    return v if (math.isfinite(v) and abs(v) <= 360.0) else None

# Verify which are still readable
alive = []
for va in CANDIDATES:
    v = read_f32(va)
    if v is not None:
        alive.append(va)
        print(f"  {hex(va)}  = {v:+.3f}°  READABLE")
    else:
        print(f"  {hex(va)}  UNREADABLE (stale)")

if not alive:
    sys.exit("[!] All candidates unreadable — need to re-run cam_yaw_scan.py")

print(f"\n[*] Watching {len(alive)} candidates. MOVE MOUSE WHILE WATCHING. Ctrl+C to stop.")
print(f"    Pinned (print every tick): {[hex(a) for a in ALWAYS_SHOW]}")
print(f"\n  {'Address':20s}  {'value':>10}  {'delta':>8}")
print("  " + "─"*42)

prev = {va: read_f32(va) for va in alive}
try:
    while True:
        time.sleep(0.05)
        printed = False

        # Always-show block: print every tick so you can see continuous movement
        for va in ALWAYS_SHOW:
            if va not in alive:
                continue
            v = read_f32(va)
            if v is None:
                continue
            p = prev.get(va)
            dy = 0.0
            if p is not None:
                dy = v - p
                if dy >  180: dy -= 360
                if dy < -180: dy += 360
            prev[va] = v
            print(f"  {hex(va):20s}  {v:>+10.3f}°  {dy:>+8.2f}°  [PINNED]")
            printed = True

        # Rest: only print on change
        for va in alive:
            if va in ALWAYS_SHOW:
                continue
            v = read_f32(va)
            if v is None:
                continue
            p = prev.get(va)
            if p is None:
                prev[va] = v
                continue
            dy = v - p
            if dy >  180: dy -= 360
            if dy < -180: dy += 360
            if abs(dy) > 0.5:
                print(f"  {hex(va):20s}  {v:>+10.3f}°  {dy:>+8.2f}°")
                printed = True
            prev[va] = v

        if printed:
            print()
except KeyboardInterrupt:
    print("\n[*] Done.")
    print("\nThe address whose value tracks your mouse (not the delta-then-zero pattern)")
    print("is the camera yaw. Note it and paste it here.")
