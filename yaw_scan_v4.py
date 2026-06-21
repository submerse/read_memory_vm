#!/usr/bin/env python3
"""
yaw_scan_v4.py — World yaw scan, fixed OOM/hang from v3.

v3 problem: 67K dirty pages → 60M f32 candidates → 60M read_virt calls → hangs.
v4 fix: store raw bytes of dirty pages ONLY (~268MB), compare before/after spin-right
        inline using struct — no per-address read_virt at all in phases 3-5.

Phases:
  1. 2MB-block probe → 3.1M readable pages
  2. CRC32 baseline (hold still)
  3. Spin LEFT >90° → CRC32 re-hash → 67K dirty pages
  4. Read raw bytes of dirty pages → snapshot B (268MB)
  5. Hold still → snapshot C → keep stable addresses (|B-C| < 0.5°)
  6. Spin RIGHT >90° → snapshot D → keep |C-D| > 91° (drops aim-offset ±70° cap)
  7. Live watch survivors
"""
import struct, sys, os, math, time, zlib
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.readline().strip(), 16)
print(f"[+] CR3={hex(CR3)}")

PITCH_VA     = 0x67388e6b8be8
PAGE         = 0x1000
MB2          = 2 * 1024 * 1024
MIN_DELTA    = 91.0
STILL_THRESH = 0.5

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
            sys.stdout.write(f"\r  {probed:,}/{n_blocks:,}  pages={len(readable_pages):,}  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        block += MB2
print(f"\r  done: {readable_blocks} blocks → {len(readable_pages):,} pages  {time.time()-t0:.0f}s\n")

def rf64(va):
    d = vm_mem.read_virt(CR3, va, 8)
    if not d: return None
    v, = struct.unpack('<d', d)
    return v if math.isfinite(v) else None

def ang_delta(a, b):
    d = abs(a - b)
    return min(d, 360.0 - d)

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

def read_dirty_raw(dirty_vas, label):
    raw_map = {}
    n = len(dirty_vas)
    t0 = time.time()
    for i, va in enumerate(dirty_vas):
        if i % 5000 == 0:
            sys.stdout.write(f"\r  {label}: {i*100//n}%  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        raw = vm_mem.read_virt(CR3, va, PAGE)
        if raw:
            raw_map[va] = raw
    sys.stdout.write(f"\r  {label}: done — {len(raw_map):,} pages  {time.time()-t0:.0f}s\n")
    return raw_map

def extract_stable(raw_b, raw_c):
    """Addresses where f32/f64 barely changed (still check)."""
    stable_f32 = {}
    stable_f64 = {}
    for pva in raw_c:
        if pva not in raw_b: continue
        rb, rc = raw_b[pva], raw_c[pva]
        n32 = len(rb) // 4
        for i in range(n32):
            off = i * 4
            vb, = struct.unpack_from('<f', rb, off)
            vc, = struct.unpack_from('<f', rc, off)
            if not (math.isfinite(vb) and math.isfinite(vc)): continue
            if abs(vc) > 360: continue
            if ang_delta(vb, vc) < STILL_THRESH:
                stable_f32[pva + off] = vc
        n64 = len(rb) // 8
        for i in range(n64):
            off = i * 8
            vb, = struct.unpack_from('<d', rb, off)
            vc, = struct.unpack_from('<d', rc, off)
            if not (math.isfinite(vb) and math.isfinite(vc)): continue
            if abs(vc) > 360: continue
            if ang_delta(vb, vc) < STILL_THRESH:
                stable_f64[pva + off] = vc
    return stable_f32, stable_f64

def extract_moved(stable_f32, stable_f64, raw_c, raw_d):
    """Addresses that changed >91° between C and D."""
    # Build page → [(offset, value)] index for fast lookup
    by_page_f32 = {}
    for addr, vc in stable_f32.items():
        pva = addr & ~(PAGE - 1)
        by_page_f32.setdefault(pva, []).append((addr & (PAGE - 1), vc))
    by_page_f64 = {}
    for addr, vc in stable_f64.items():
        pva = addr & ~(PAGE - 1)
        by_page_f64.setdefault(pva, []).append((addr & (PAGE - 1), vc))

    surv_f32 = {}
    surv_f64 = {}
    for pva in raw_d:
        if pva not in raw_c: continue
        rd = raw_d[pva]
        for off, vc in by_page_f32.get(pva, []):
            if off + 4 > len(rd): continue
            vd, = struct.unpack_from('<f', rd, off)
            if not math.isfinite(vd): continue
            if ang_delta(vc, vd) >= MIN_DELTA:
                surv_f32[pva + off] = vd
        for off, vc in by_page_f64.get(pva, []):
            if off + 8 > len(rd): continue
            vd, = struct.unpack_from('<d', rd, off)
            if not math.isfinite(vd): continue
            if ang_delta(vc, vd) >= MIN_DELTA:
                surv_f64[pva + off] = vd
    return surv_f32, surv_f64

def countdown(msg, secs):
    for i in range(secs, 0, -1):
        sys.stdout.write(f"\r  {msg}  {i}s…  ")
        sys.stdout.flush()
        time.sleep(1)
    print(f"\r  {msg}  → GO!                    ")

fmt = lambda v: f"{v:+9.3f}" if v is not None else "      N/A"

# ── Phase 1: baseline CRC ─────────────────────────────────────────────────────
print(f"Pitch check: {fmt(rf64(PITCH_VA))}°\n")
input("Phase 1 — Hold STILL. Press Enter when ready… ")
snap1 = hash_all("baseline")

# ── Phase 2: spin left, CRC re-hash, find dirty pages ────────────────────────
print()
countdown("Phase 2 — Spin LEFT PAST 90° then HOLD — hashing in:", 5)
snap2 = hash_all("spin-left")
dirty = [va for va in snap2 if va in snap1 and snap1[va] != snap2[va]]
print(f"  {len(dirty):,} dirty pages\n")
del snap1, snap2   # free CRC memory

if not dirty:
    sys.exit("[!] 0 dirty pages")

# ── Phase 3: snapshot B (dirty pages raw, after spin left) ───────────────────
print("Reading raw bytes of dirty pages (snapshot B)…")
raw_b = read_dirty_raw(dirty, "snap-B")
mem_mb = sum(len(v) for v in raw_b.values()) // (1024*1024)
print(f"  {mem_mb} MB in memory\n")

# ── Phase 4: still filter → snapshot C ───────────────────────────────────────
countdown("Phase 4 — HOLD STILL — snapshotting in:", 5)
raw_c = read_dirty_raw(dirty, "snap-C")

print("  Extracting stable addresses (|B-C| < 0.5°)…")
stable_f32, stable_f64 = extract_stable(raw_b, raw_c)
del raw_b
print(f"  → {len(stable_f32):,} f32  +  {len(stable_f64):,} f64 stable\n")

if not stable_f32 and not stable_f64:
    sys.exit("[!] 0 stable candidates — hold completely still in phase 4")

# ── Phase 5: spin right, snapshot D, apply >91° delta filter ─────────────────
countdown("Phase 5 — Spin RIGHT PAST 90° then HOLD — snapshotting in:", 5)
time.sleep(5)
raw_d = read_dirty_raw(dirty, "snap-D")

print("  Extracting moved addresses (|C-D| > 91°)…")
surv_f32, surv_f64 = extract_moved(stable_f32, stable_f64, raw_c, raw_d)
del raw_c, raw_d
print(f"  → {len(surv_f32):,} f32  +  {len(surv_f64):,} f64 changed >91°\n")

all_surv = {**surv_f32, **surv_f64}
if not all_surv:
    sys.exit("[!] 0 survivors — did you spin past 90°?")

print("=" * 70)
for va in sorted(all_surv):
    kind = 'f64' if va in surv_f64 else 'f32'
    dist_mb = (va - PITCH_VA) / (1024 * 1024)
    print(f"  [{kind}] {hex(va):24s}  = {all_surv[va]:+.3f}°  ({dist_mb:+.1f} MB from pitch)")
print("=" * 70)

# ── Live watch ─────────────────────────────────────────────────────────────────
print("\n[WATCH] Spin left/right — track which value follows. Ctrl+C to stop.\n")
watch = sorted(all_surv)

def rv(va):
    if va in surv_f64: return rf64(va)
    d = vm_mem.read_virt(CR3, va, 4)
    if not d: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

try:
    while True:
        p = rf64(PITCH_VA)
        line = f"  pitch={fmt(p)}°  |"
        for va in watch:
            v = rv(va)
            line += f"  {hex(va)}={fmt(v)}°"
        sys.stdout.write(f"\r{line}   ")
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
    print(f"Saved yaw → {hex(va)}  ({dist_mb:+.1f} MB from pitch)  current={fmt(rv(va))}°")
