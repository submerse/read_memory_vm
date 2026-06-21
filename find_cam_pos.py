#!/usr/bin/env python3
"""
find_cam_pos.py — Scan pitch/yaw pages for large f64/f32 values (world coordinates).
Camera world position must be somewhere near our confirmed pitch/yaw addresses.

Run: sudo python3 find_cam_pos.py
Then walk around in-game to see which values change.
"""
import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

KNOWN_PITCH_VA = 0x7fe8a80cdb18
KNOWN_YAW_VA   = 0x7fe890763860
PAGE_SIZE = 0x1000

# ── CR3 ──────────────────────────────────────────────────────────────────────
def probe(cr3, va):
    return vm_mem.read_virt(cr3, va, 4) is not None

def find_cr3():
    BELOW = vm_mem.BELOW_4G_SIZE
    def ok(e):
        if not e or not (e & 1): return False
        pa = e & 0x000FFFFFFFFFF000
        if pa < 0x1000 or (0x80000000 <= pa < 0x100000000): return False
        if e & (1 << 7): return False
        try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
        except: return False
    for fo in range(0x1000, vm_mem.RAM_SIZE, 0x1000):
        try: e = vm_mem.read_u64(fo + 0xFF*8)
        except: continue
        if not ok(e): continue
        gpa = fo if fo < BELOW else fo + 0x80000000
        if probe(gpa, KNOWN_PITCH_VA) and probe(gpa, KNOWN_YAW_VA):
            print(f"[+] CR3={hex(gpa)}")
            return gpa
    return None

cr3 = 0
try:
    with open('/tmp/fortnite_cr3.txt') as f: cr3 = int(f.read().strip(), 16)
except: pass
if not cr3 or not probe(cr3, KNOWN_PITCH_VA):
    cr3 = find_cr3()
    if not cr3: sys.exit("[!] CR3 not found")

# ── Scan nearby pages for large values ────────────────────────────────────────

def scan_page_for_large(cr3, base_va, label, threshold=500.0):
    raw = vm_mem.read_virt(cr3, base_va, PAGE_SIZE)
    if raw is None:
        print(f"  [{label}] page unreadable")
        return {}
    results = {}
    for off in range(0, PAGE_SIZE - 8, 8):
        v64, = struct.unpack_from('<d', raw, off)
        if math.isfinite(v64) and abs(v64) > threshold:
            va = base_va + off
            results[va] = ('f64', v64)
    for off in range(0, PAGE_SIZE - 4, 4):
        v32, = struct.unpack_from('<f', raw, off)
        if math.isfinite(v32) and abs(v32) > threshold:
            va = base_va + off
            # skip if already flagged as part of an f64
            if va not in results and (va - 4) not in results:
                results[va] = ('f32', v32)
    return results

print(f"\n[*] Scanning pages near pitch_va ({hex(KNOWN_PITCH_VA)}) and yaw_va ({hex(KNOWN_YAW_VA)}) for |value| > 500...\n")

pitch_page = KNOWN_PITCH_VA & ~0xFFF
yaw_page   = KNOWN_YAW_VA   & ~0xFFF

# Scan pitch page and 3 pages before/after
all_large = {}
for offset in range(-3, 4):
    page_va = pitch_page + offset * PAGE_SIZE
    r = scan_page_for_large(cr3, page_va, f"pitch+{offset*4}KB")
    for va, (typ, v) in r.items():
        dist = va - KNOWN_PITCH_VA
        all_large[va] = (typ, v, dist, 'near_pitch')

# Scan yaw page and 3 pages before/after
for offset in range(-3, 4):
    page_va = yaw_page + offset * PAGE_SIZE
    r = scan_page_for_large(cr3, page_va, f"yaw+{offset*4}KB")
    for va, (typ, v) in r.items():
        dist = va - KNOWN_YAW_VA
        all_large[va] = (typ, v, dist, 'near_yaw')

if not all_large:
    print("  No large values found in scanned pages.")
    sys.exit(0)

print(f"  Found {len(all_large)} large-magnitude values:\n")
print(f"  {'VA':22s}  {'type':5s}  {'value':>16s}  {'dist_from_ref':>14s}  source")
print("  " + "─"*80)
for va in sorted(all_large):
    typ, v, dist, src = all_large[va]
    print(f"  {hex(va):22s}  {typ:5s}  {v:>16.3f}  {dist:>+14d}  {src}")

# ── Watch the top candidates ──────────────────────────────────────────────────

print(f"\n[WATCH] Walk around in-game. Watching all large-value addresses for changes.")
print(f"  Values that change when walking = candidate camera/player positions.\n")

def read_val(va, typ):
    raw = vm_mem.read_virt(cr3, va, 8 if typ == 'f64' else 4)
    if raw is None: return None
    fmt = '<d' if typ == 'f64' else '<f'
    v, = struct.unpack(fmt, raw[:8 if typ == 'f64' else 4])
    return v if math.isfinite(v) else None

prev = {va: read_val(va, typ) for va, (typ, v, d, s) in all_large.items()}

try:
    while True:
        time.sleep(0.1)
        changed = []
        for va, (typ, v0, dist, src) in all_large.items():
            v = read_val(va, typ)
            p = prev.get(va)
            if v is None or p is None: continue
            if abs(v - p) > 1.0:
                changed.append((va, typ, p, v, dist, src))
            prev[va] = v
        if changed:
            print(f"  [{time.strftime('%H:%M:%S')}] CHANGED:")
            for va, typ, p, v, dist, src in changed:
                print(f"    {hex(va):22s} {typ} {p:>14.3f} → {v:>14.3f}  Δ={v-p:>+10.3f}  (dist={dist:+d} from {src})")
            print()
except KeyboardInterrupt:
    print("\n[*] Done.")
