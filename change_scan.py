#!/usr/bin/env python3
"""
change_scan.py — Find pitch/yaw via still/moved cycles at PAGE-HASH level.

Works on page CRC32s (124K × 4B = 500KB) instead of individual f32s (97M × 250B = 24GB).
Cycles:
  HOLD STILL  → hash pages → keep pages whose hash DIDN'T change
  MOVE MOUSE  → hash pages → keep pages whose hash DID change
  repeat until <20 pages → dump f32 values from those pages
"""
import struct, sys, os, math, time, zlib
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.read().strip(), 16)
print(f"CR3 = {hex(CR3)}\n")

PAGE = 0x1000

# ── Page table walk to find readable pages ────────────────────────────────────
def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def walk_mapped_regions(cr3):
    regions = []
    pml4 = cr3 & 0x000FFFFFFFFFF000
    for i4 in range(256):
        e4 = read64(pml4 + i4 * 8)
        if not e4 or not (e4 & 1): continue
        pdpt = e4 & 0x000FFFFFFFFFF000
        if not pa_ok(pdpt): continue
        for i3 in range(512):
            e3 = read64(pdpt + i3 * 8)
            if not e3 or not (e3 & 1): continue
            if e3 & (1 << 7):
                regions.append(((i4 << 39) | (i3 << 30), 1 << 30))
                continue
            pd = e3 & 0x000FFFFFFFFFF000
            if not pa_ok(pd): continue
            run = None; cnt = 0
            for i2 in range(512):
                e2 = read64(pd + i2 * 8)
                p = bool(e2 and (e2 & 1))
                if p:
                    if run is None: run = (i4 << 39) | (i3 << 30) | (i2 << 21)
                    cnt += 1
                else:
                    if run: regions.append((run, cnt << 21)); run = None; cnt = 0
            if run: regions.append((run, cnt << 21))
    return regions

print("Mapping readable pages…")
regions = walk_mapped_regions(CR3)
VA_LO, VA_HI  = 0x7ff000000000, 0x7fff00000000
MAX_REGION_MB = 256

readable_pages = []
for base, size in regions:
    if base < VA_LO or base >= VA_HI: continue
    if size > MAX_REGION_MB * 1024 * 1024: continue
    va = base
    while va < base + size:
        if vm_mem.read_virt(CR3, va, 4) is not None:
            readable_pages.append(va)
        va += PAGE

print(f"  {len(readable_pages):,} readable pages\n")
if not readable_pages:
    sys.exit("[FAIL] No readable pages — CR3 wrong or wrong range")

# ── Page hashing (cheap: CRC32 per 4KB page) ─────────────────────────────────
def snap_hashes(page_set=None):
    pages = page_set if page_set is not None else readable_pages
    n = len(pages)
    h = {}
    for i, va in enumerate(pages):
        if i % 5000 == 0:
            sys.stdout.write(f"\r  hashing {i}/{n} ({i*100//n if n else 0}%)…  ")
            sys.stdout.flush()
        raw = vm_mem.read_virt(CR3, va, PAGE)
        if raw:
            h[va] = zlib.crc32(raw)
    sys.stdout.write(f"\r  {len(h):,} pages hashed.                        \n")
    return h

def countdown(msg, secs):
    for i in range(secs, 0, -1):
        sys.stdout.write(f"\r  {msg}  {i}s…  ")
        sys.stdout.flush()
        time.sleep(1)
    sys.stdout.write(f"\r  {msg}  → snapping now…\n")

# ── Initial baseline (hold still) ────────────────────────────────────────────
print("=== HOLD STILL — freeze mouse ===")
countdown("Snap A in", 3)
snap_a = snap_hashes()

countdown("Snap B — STILL HOLDING", 4)
snap_b = snap_hashes()

# Pages stable while still
stable = [va for va in snap_a if va in snap_b and snap_a[va] == snap_b[va]]
print(f"  → {len(stable):,} stable pages (didn't change while still)\n")

# ── Cycles ────────────────────────────────────────────────────────────────────
cycle = 0
candidates = stable

while len(candidates) > 20:
    cycle += 1

    print(f"=== Cycle {cycle}A — MOVE MOUSE continuously ===")
    countdown("Snap in", 3)
    move_a = snap_hashes(candidates)
    countdown("Keep moving, snap again", 4)
    move_b = snap_hashes(candidates)

    changed = [va for va in candidates if va in move_a and va in move_b and move_a[va] != move_b[va]]
    print(f"  → {len(changed):,} pages changed during movement\n")
    candidates = changed

    if len(candidates) <= 20:
        break

    print(f"=== Cycle {cycle}B — HOLD STILL again ===")
    countdown("Snap in", 3)
    still_a = snap_hashes(candidates)
    countdown("KEEP STILL, snap again", 4)
    still_b = snap_hashes(candidates)

    stable2 = [va for va in candidates if va in still_a and va in still_b and still_a[va] == still_b[va]]
    print(f"  → {len(stable2):,} stable pages\n")
    candidates = stable2

# ── Dump f32 from surviving pages ────────────────────────────────────────────
print("=" * 60)
print(f"[*] {len(candidates)} page(s) remain — scanning for angle-range f32\n")
print(f"  {'VA':22s}  value   [+4]    [+8]    [+12]")
print("  " + "-" * 55)

def read_f32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if not d: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

try:
    while True:
        for pva in sorted(candidates):
            raw = vm_mem.read_virt(CR3, pva, PAGE)
            if not raw: continue
            for off in range(0, PAGE - 3, 4):
                v, = struct.unpack_from('<f', raw, off)
                if math.isfinite(v) and abs(v) <= 360.0:
                    va = pva + off
                    v4 = read_f32(va + 4)
                    v8 = read_f32(va + 8)
                    v12 = read_f32(va + 12)
                    fmt = lambda x: f"{x:+8.3f}" if x is not None else "    None"
                    print(f"  {hex(va):22s}  {fmt(v)}  {fmt(v4)}  {fmt(v8)}  {fmt(v12)}")
        print()
        time.sleep(0.4)
except KeyboardInterrupt:
    pass

print("\nEnter pitch VA (hex) to save, or Enter to skip: ", end='', flush=True)
ans = input().strip()
if ans:
    va = int(ans, 16)
    with open('/tmp/fortnite_pitch_va.txt', 'w') as f: f.write(hex(va))
    print(f"Saved pitch → {hex(va)}")
    v4 = read_f32(va + 4)
    if v4 is not None and abs(v4) <= 360:
        with open('/tmp/fortnite_yaw_va.txt', 'w') as f: f.write(hex(va + 4))
        print(f"Saved yaw  → {hex(va + 4)}")
