#!/usr/bin/env python3
"""
find_health_phys.py — Find health by scanning raw physical RAM (no CR3 needed).

Reads all physical RAM in 64MB chunks, uses numpy for fast float scanning.
Damage filter removes coincidental matches.

Run: sudo python3 find_health_phys.py
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

try:
    import numpy as np
    def scan_chunk(raw, base_off, target, tol, out):
        arr = np.frombuffer(raw, dtype=np.float32)
        idx = np.where(np.isfinite(arr) & (np.abs(arr - target) <= tol))[0]
        for i in idx:
            out[base_off + int(i) * 4] = float(arr[i])
except ImportError:
    np = None
    def scan_chunk(raw, base_off, target, tol, out):
        n = len(raw) // 4
        vals = struct.unpack_from(f'<{n}f', raw)
        for i, v in enumerate(vals):
            if math.isfinite(v) and abs(v - target) <= tol:
                out[base_off + i * 4] = v

RAM_SIZE = vm_mem.RAM_SIZE
BELOW    = vm_mem.BELOW_4G_SIZE
CHUNK    = 64 * 1024 * 1024

health1 = float(input("Current health (non-round, e.g. 73): ").strip())
tol = 0.5
using = "numpy" if np else "struct (slow — install numpy for speed)"
print(f"\n[*] Scanning {RAM_SIZE//1024**3}GB RAM for {health1} ±{tol}  [{using}]")

t0   = time.time()
snap = {}
fo   = 0
while fo < RAM_SIZE:
    # skip MMIO hole
    if BELOW <= fo < 0x100000000:
        fo = 0x100000000
        continue
    size = min(CHUNK, RAM_SIZE - fo)
    # also don't read across MMIO hole
    if fo < BELOW and fo + size > BELOW:
        size = BELOW - fo
    try:
        raw = vm_mem.read_phys(fo if fo < BELOW else fo - BELOW, size)
    except:
        fo += size
        continue
    if raw:
        scan_chunk(raw, fo, health1, tol, snap)
    fo += size
    pct = fo * 100 // RAM_SIZE
    sys.stdout.write(f"\r  {pct}%  {fo//1024**3}GB scanned  {len(snap):,} hits  {time.time()-t0:.0f}s")
    sys.stdout.flush()

print(f"\n[*] Phase 1: {len(snap):,} addresses in {time.time()-t0:.0f}s")

if not snap:
    sys.exit("[!] Nothing found — health may not be a plain float.")

input("\nTake DAMAGE, then press Enter…")
health2 = float(input("New health: ").strip())

survivors = {}
for fo, old_v in snap.items():
    flat = fo if fo < BELOW else fo - BELOW
    try: raw = vm_mem.read_phys(flat, 4)
    except: continue
    if not raw: continue
    v, = struct.unpack('<f', raw)
    if abs(v - health2) <= tol:
        survivors[fo] = (old_v, v)

print(f"\n[+] {len(survivors)} survivor(s):")
for fo, (v1, v2) in sorted(survivors.items()):
    gpa = fo if fo < BELOW else fo + 0x80000000
    print(f"  flat={hex(fo)}  gpa={hex(gpa)}  {v1:.1f} → {v2:.1f}")

if survivors:
    with open('/tmp/fortnite_health_gpa.txt', 'w') as f:
        for fo in survivors:
            gpa = fo if fo < BELOW else fo + 0x80000000
            f.write(f"{hex(gpa)}\n")
    print("[*] Saved GPAs → /tmp/fortnite_health_gpa.txt")
