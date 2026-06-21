#!/usr/bin/env python3
"""
quick_yaw.py — Dead-simple yaw finder. No dirty-page tricks.

1. Scan all heap pages, record every f32 in [-180, 180].
2. User moves mouse ~90° in one direction.
3. Re-scan, keep only values that changed by > 10°.
4. Repeat once more to narrow down.
5. Watch survivors.

Run: sudo python3 quick_yaw.py
"""
import struct, sys, os, math, time, zlib
from collections import defaultdict
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

SCAN_START = 0x7fe700000000
SCAN_END   = 0x7fee00000000
PAGE_SIZE  = 0x1000

# ── CR3 ──────────────────────────────────────────────────────────────────────
def _pml4_ok(e):
    if not e or not (e & 1): return False
    pa = e & 0x000FFFFFFFFFF000
    if pa < 0x1000 or (0x80000000 <= pa < 0x100000000): return False
    if e & (1 << 7): return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def find_cr3():
    BELOW = vm_mem.BELOW_4G_SIZE
    for fo in range(0x1000, vm_mem.RAM_SIZE, 0x1000):
        try: e = vm_mem.read_u64(fo + 0xFF*8)
        except: continue
        if not _pml4_ok(e): continue
        gpa = fo if fo < BELOW else fo + 0x80000000
        if vm_mem.read_virt(gpa, SCAN_START, 4) is not None:
            return gpa
    return None

cr3 = 0
try:
    with open('/tmp/fortnite_cr3.txt') as f:
        cr3 = int(f.read().strip(), 16)
except: pass
if not cr3 or vm_mem.read_virt(cr3, SCAN_START, 4) is None:
    print("[*] Finding CR3…")
    cr3 = find_cr3()
    if not cr3: sys.exit("[!] CR3 not found")
print(f"[+] CR3={hex(cr3)}\n")

# ── Full scan ─────────────────────────────────────────────────────────────────
def full_scan():
    """Return {va: value} for every f32 in [-180,180] across the heap."""
    vals = {}
    n = (SCAN_END - SCAN_START) // PAGE_SIZE
    done = 0
    t0 = time.time()
    for page_va in range(SCAN_START, SCAN_END, PAGE_SIZE):
        raw = vm_mem.read_virt(cr3, page_va, PAGE_SIZE)
        done += 1
        if done % 50000 == 0:
            sys.stdout.write(f"\r  {done}/{n}  {len(vals):,} found  {time.time()-t0:.0f}s…  ")
            sys.stdout.flush()
        if raw is None: continue
        for off in range(0, PAGE_SIZE - 4, 4):
            v, = struct.unpack_from('<f', raw, off)
            if math.isfinite(v) and abs(v) <= 180.0:
                vals[page_va + off] = v
    sys.stdout.write(f"\r  Done in {time.time()-t0:.0f}s — {len(vals):,} floats in [-180,180].\n")
    return vals

print("[SCAN 1] Hold still…")
snap1 = full_scan()

input("\n  Now move mouse ~90° in ONE direction, hold there, then press Enter…")

print("[SCAN 2] Re-scanning…")
snap2 = full_scan()

# Keep values that changed by > 10°
print("\n[FILTER] Keeping values that changed by > 10°…")
survivors = {}
for va, v1 in snap1.items():
    v2 = snap2.get(va)
    if v2 is None: continue
    dy = v2 - v1
    if dy > 180: dy -= 360
    if dy < -180: dy += 360
    if abs(dy) > 10.0:
        survivors[va] = (v1, v2, dy)

print(f"  {len(survivors):,} survivors after first move.\n")

if not survivors:
    sys.exit("[!] Nothing changed by >10°. Is the camera actually rotating in-game?")

if len(survivors) > 500:
    input(f"  Still {len(survivors):,} — move mouse another ~90° in the SAME direction, then Enter…")
    print("[SCAN 3] Re-scanning…")
    snap3 = full_scan()
    survivors2 = {}
    for va, (v1, v2, dy1) in survivors.items():
        v3 = snap3.get(va)
        if v3 is None: continue
        dy = v3 - v2
        if dy > 180: dy -= 360
        if dy < -180: dy += 360
        # same direction as first move
        if abs(dy) > 5.0 and (dy * dy1) > 0:
            survivors2[va] = (v1, v2, v3)
    survivors = {va: (v1, v2, v3) for va, (v1, v2, v3) in survivors2.items()}
    print(f"  {len(survivors):,} after second filter.\n")

# Print top candidates sorted by total delta
print(f"{'VA':22s}  {'v1':>10s}  {'v2':>10s}  {'Δ':>8s}")
print("─" * 60)
by_delta = sorted(survivors.items(), key=lambda x: abs(x[1][-1] - x[1][0]), reverse=True)
for va, vals in by_delta[:30]:
    v_first = vals[0]
    v_last  = vals[-1]
    dy = v_last - v_first
    if dy > 180: dy -= 360
    if dy < -180: dy += 360
    print(f"  {hex(va):20s}  {v_first:>+10.2f}°  {v_last:>+10.2f}°  {dy:>+8.2f}°")

if not by_delta:
    sys.exit("[!] No candidates.")

# Watch top candidates
print(f"\n[WATCH] Top candidates — move mouse to confirm yaw. Ctrl+C to stop.\n")
watch_vas = [va for va, _ in by_delta[:10]]
prev = {va: survivors[va][-1] for va in watch_vas}

try:
    while True:
        time.sleep(1)
        parts = []
        for va in watch_vas:
            raw = vm_mem.read_virt(cr3, va, 4)
            if raw is None: continue
            v, = struct.unpack('<f', raw)
            if math.isfinite(v):
                parts.append(f"{hex(va)}={v:+.1f}°")
                prev[va] = v
        print(f"  {time.strftime('%H:%M:%S')}  {' | '.join(parts)}")
except KeyboardInterrupt:
    print("\n[*] Done.")
    best = watch_vas[0]
    print(f"\n  Best candidate: {hex(best)} = {prev.get(best, '?')}")
    print(f"  Update KNOWN_YAW_VA = {hex(best)}")
