#!/usr/bin/env python3
"""
yaw_scan_v3.py — Find world-space yaw via full page-walk + >91° delta filter.

Full region scan (same 2MB-block probe as pitch_scan_v4.py).
Spinning >90° filters out aim-offset clone (caps at ±70°).

Phases:
  1. Build readable page list (2MB-block probe across all regions)
  2. Baseline hash (hold still)
  3. Spin LEFT past 90° → re-hash → dirty pages → f32/f64 that changed >91°
  4. Hold still → stable filter
  5. Spin RIGHT past 90° → keep values that changed >91° again
  6. Live watch survivors — spin to confirm, enter yaw VA
"""
import struct, sys, os, math, time, zlib
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.readline().strip(), 16)
print(f"[+] CR3={hex(CR3)}")

PITCH_VA     = 0x67388e6b8be8   # confirmed this session
PAGE         = 0x1000
MB2          = 2 * 1024 * 1024
MIN_DELTA    = 91.0   # > aim-offset cap of ~70°
STILL_THRESH = 0.5

# ── Page table walk (same as pitch_scan_v4) ────────────────────────────────────
def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def walk_all_regions(cr3):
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

print("Walking page table…")
regions = walk_all_regions(CR3)
n_blocks = sum(s // MB2 for _, s in regions)
print(f"  {len(regions)} regions  {n_blocks:,} × 2MB blocks\n")

print("Probing readable 2MB blocks…")
readable_pages = []
t0 = time.time()
probed = readable_blocks = 0
for base, size in regions:
    block = base
    while block < base + size:
        if vm_mem.read_virt(CR3, block, 4) is not None:
            readable_blocks += 1
            for off in range(0, MB2, PAGE):
                va = block + off
                if vm_mem.read_virt(CR3, va, 4) is not None:
                    readable_pages.append(va)
        probed += 1
        if probed % 10000 == 0:
            sys.stdout.write(f"\r  {probed:,}/{n_blocks:,}  blocks={readable_blocks}  pages={len(readable_pages):,}  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        block += MB2
print(f"\r  done: {readable_blocks} blocks → {len(readable_pages):,} readable pages  {time.time()-t0:.0f}s\n")

# ── Helpers ────────────────────────────────────────────────────────────────────
def rf32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if not d: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

def rf64(va):
    d = vm_mem.read_virt(CR3, va, 8)
    if not d: return None
    v, = struct.unpack('<d', d)
    return v if math.isfinite(v) else None

def ang_delta(a, b):
    d = abs(a - b)
    return min(d, 360 - d)

def hash_all(label):
    n = len(readable_pages)
    h = {}
    t0 = time.time()
    for i, va in enumerate(readable_pages):
        if i % 50000 == 0:
            sys.stdout.write(f"\r  {label}: {i*100//n}%  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        raw = vm_mem.read_virt(CR3, va, PAGE)
        if raw:
            h[va] = zlib.crc32(raw)
    sys.stdout.write(f"\r  {label}: done — {len(h):,} pages  {time.time()-t0:.0f}s\n")
    return h

def countdown(msg, secs):
    for i in range(secs, 0, -1):
        sys.stdout.write(f"\r  {msg}  {i}s…  ")
        sys.stdout.flush()
        time.sleep(1)
    print(f"\r  {msg}  → GO!                    ")

fmt = lambda v: f"{v:+9.3f}" if v is not None else "      N/A"

# ── Phase 1: baseline ─────────────────────────────────────────────────────────
p = rf64(PITCH_VA) or rf32(PITCH_VA)
print(f"Pitch check: {fmt(p)}°\n")
input("Phase 1 — Hold STILL. Press Enter… ")
snap1 = hash_all("baseline")

# ── Phase 2: spin LEFT >90° ────────────────────────────────────────────────────
print()
countdown("Phase 2 — Spin LEFT PAST 90° then HOLD — hashing in:", 5)
snap2 = hash_all("spin-left")

dirty = [va for va in snap2 if va in snap1 and snap1[va] != snap2[va]]
print(f"  {len(dirty):,} dirty pages\n")

cands_f32, cands_f64 = {}, {}
for va in dirty:
    raw = vm_mem.read_virt(CR3, va, PAGE)
    if not raw: continue
    for off in range(0, len(raw) - 3, 4):
        v, = struct.unpack_from('<f', raw, off)
        if math.isfinite(v) and abs(v) <= 360.0:
            cands_f32[va + off] = v
    for off in range(0, len(raw) - 7, 8):
        v, = struct.unpack_from('<d', raw, off)
        if math.isfinite(v) and abs(v) <= 360.0:
            cands_f64[va + off] = v

print(f"Phase 3: {len(cands_f32):,} f32 + {len(cands_f64):,} f64 in [-360,360]")
print(f"  (pitch sanity: {fmt(rf64(PITCH_VA) or rf32(PITCH_VA))}°)\n")

# ── Phase 3b: delta >91° filter (reject aim-offset cap at ±70°) ──────────────
# Read current value and compare to baseline value captured in dirty page
# Note: snap2 was taken AFTER spin, so current values should be near spin endpoint
# We re-read now to get current, compare to baseline re-read
print("  Re-reading baselines for delta filter…")
pre_f32, pre_f64 = {}, {}
for va in cands_f32:
    raw1_pg = snap1.get(va & ~(PAGE-1))  # we only stored CRC, not raw - re-read baseline indirectly
    # Just read current value; we'll compare before vs after still+spin-right
    pre_f32[va] = rf32(va)
for va in cands_f64:
    pre_f64[va] = rf64(va)

# ── Phase 4: still filter ─────────────────────────────────────────────────────
print()
countdown("Phase 4 — HOLD STILL in:", 3)
still_a_f32 = {va: rf32(va) for va in cands_f32}
still_a_f64 = {va: rf64(va) for va in cands_f64}
time.sleep(4)

cands_f32 = {va: v for va, v0 in still_a_f32.items()
             if (v := rf32(va)) is not None and v0 is not None and ang_delta(v, v0) < STILL_THRESH}
cands_f64 = {va: v for va, v0 in still_a_f64.items()
             if (v := rf64(va)) is not None and v0 is not None and ang_delta(v, v0) < STILL_THRESH}
print(f"  → {len(cands_f32):,} f32  +  {len(cands_f64):,} f64 stable\n")

# ── Phase 5: spin RIGHT >90°, keep those that changed >91° ────────────────────
countdown("Phase 5 — Spin RIGHT PAST 90° then HOLD — starting in:", 5)
pre5_f32 = {va: rf32(va) for va in cands_f32}
pre5_f64 = {va: rf64(va) for va in cands_f64}
time.sleep(5)

surv_f32, surv_f64 = {}, {}
for va, v0 in pre5_f32.items():
    v = rf32(va)
    if v is None or v0 is None: continue
    if ang_delta(v, v0) >= MIN_DELTA:
        surv_f32[va] = v

for va, v0 in pre5_f64.items():
    v = rf64(va)
    if v is None or v0 is None: continue
    if ang_delta(v, v0) >= MIN_DELTA:
        surv_f64[va] = v

print(f"  → {len(surv_f32):,} f32  +  {len(surv_f64):,} f64 changed >91°\n")

all_surv = {**surv_f32, **surv_f64}
if not all_surv:
    print("[!] 0 survivors — did you spin past 90°?")
    sys.exit()

print("=" * 64)
for va in sorted(all_surv):
    kind = 'f64' if va in surv_f64 else 'f32'
    dist_mb = (va - PITCH_VA) / (1024 * 1024)
    print(f"  [{kind}] {hex(va):24s}  = {all_surv[va]:+.3f}°  ({dist_mb:+.1f} MB from pitch)")
print("=" * 64)

# ── Live watch ─────────────────────────────────────────────────────────────────
print("\n[WATCH] Spin left/right. Ctrl+C when you identify yaw.\n")
watch = sorted(all_surv)
try:
    while True:
        p = rf64(PITCH_VA) or rf32(PITCH_VA)
        sys.stdout.write(f"\r  pitch={fmt(p)}°   ")
        for va in watch:
            v = (rf64 if va in surv_f64 else rf32)(va)
            sys.stdout.write(f"  {hex(va)}={fmt(v)}°  ")
        sys.stdout.flush()
        time.sleep(0.15)
except KeyboardInterrupt:
    pass

print("\n\nYaw VA (hex): ", end='', flush=True)
ans = input().strip()
if ans:
    va = int(ans, 16)
    with open('/tmp/fortnite_yaw_va.txt', 'w') as f: f.write(hex(va))
    dist_mb = (va - PITCH_VA) / (1024 * 1024)
    v = (rf64 if va in surv_f64 else rf32)(va)
    print(f"Saved yaw → {hex(va)}  ({dist_mb:+.1f} MB from pitch)  value={fmt(v)}°")
