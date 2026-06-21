#!/usr/bin/env python3
"""
watch_health.py — Live-watch physical health candidates + optional damage filter.

Reads GPAs from /tmp/fortnite_health_gpa.txt, watches them all live,
optionally filters by a new health value.

Run: sudo python3 watch_health.py
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

BELOW = vm_mem.BELOW_4G_SIZE

with open('/tmp/fortnite_health_gpa.txt') as f:
    gpas = [int(l.strip(), 16) for l in f if l.strip()]

print(f"[*] Loaded {len(gpas)} candidate GPAs")

def read_gpa_f32(gpa):
    flat = gpa if gpa < BELOW else gpa - BELOW
    try:
        raw = vm_mem.read_phys(flat, 4)
        if raw:
            v, = struct.unpack('<f', raw)
            return v if math.isfinite(v) else None
    except: pass
    return None

# Optional damage filter first
ans = input("\nDo a damage filter now to narrow down? [y/N] ").strip().lower()
if ans == 'y':
    cur = float(input("Current health: ").strip())
    input("Take DAMAGE, then press Enter…")
    new = float(input("New health: ").strip())
    tol = 0.5
    survivors = []
    for gpa in gpas:
        v = read_gpa_f32(gpa)
        if v is not None and abs(v - new) <= tol:
            survivors.append(gpa)
            print(f"  [+] GPA={hex(gpa)}  = {v:.1f}")
    print(f"\n{len(survivors)} survivors")
    if survivors:
        gpas = survivors
        with open('/tmp/fortnite_health_gpa.txt', 'w') as f:
            for g in gpas:
                f.write(f"{hex(g)}\n")

if not gpas:
    sys.exit("[!] No candidates left.")

print(f"\n[*] Watching {len(gpas)} GPA(s) — Ctrl+C to stop\n")
prev = {gpa: read_gpa_f32(gpa) for gpa in gpas}
for gpa, v in prev.items():
    print(f"  {hex(gpa):20s} = {v:.1f}" if v is not None else f"  {hex(gpa):20s} = N/A")
print()

try:
    while True:
        time.sleep(0.15)
        for gpa in gpas:
            v = read_gpa_f32(gpa)
            p = prev.get(gpa)
            if v is not None and p is not None and abs(v - p) > 0.1:
                print(f"  {hex(gpa)}  {p:.1f} → {v:.1f}  Δ={v-p:+.1f}")
            prev[gpa] = v
except KeyboardInterrupt:
    pass

print(f"\n[RESULT] Final values:")
for gpa in gpas:
    v = read_gpa_f32(gpa)
    print(f"  {hex(gpa):20s} = {v}")
