#!/usr/bin/env python3
"""
yaw_scan_v7.py — World yaw with strict still-filter between spins.

v6 problem: 53K survivors — physics/animation also changes >91° during spin.
v7 fix: between spin-left and spin-right, take TWO snapshots while completely
        still (5s apart). Only keep values where |X-Y| < 0.1°. This cuts
        oscillating physics/animation data. Then spin-right and require >91°.

Flow:
  1. CRC baseline (still)
  2. Spin LEFT >90° → CRC → dirty pages
  3. HOLD STILL 5s → raw snapshot X
  4. HOLD STILL 5s more → raw snapshot Y
  5. Keep only |X-Y| < 0.1° (strict still filter — kills oscillating data)
  6. Spin RIGHT >90° → raw snapshot Z
  7. Keep |X-Z| > 91° (world yaw survivors)
  8. Live watch — clean multi-line display
"""
import struct, sys, os, math, time, zlib
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

try:
    import numpy as np
    USE_NP = True
except ImportError:
    USE_NP = False

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.readline().strip(), 16)
print(f"[+] CR3={hex(CR3)}  numpy={'yes' if USE_NP else 'no'}")

PITCH_VA     = 0x67388e6b8be8
PAGE         = 0x1000
MB2          = 2 * 1024 * 1024
MIN_DELTA    = 91.0
STILL_STRICT = 0.1   # must be this stable while holding still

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
probed = rb_count = 0
for base, size in regions:
    block = base
    while block < base + size:
        if vm_mem.read_virt(CR3, block, 4) is not None:
            rb_count += 1
            for off in range(0, MB2, PAGE):
                va = block + off
                if vm_mem.read_virt(CR3, va, 4) is not None:
                    readable_pages.append(va)
        probed += 1
        if probed % 10000 == 0:
            sys.stdout.write(f"\r  {probed:,}/{n_blocks:,}  pages={len(readable_pages):,}  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        block += MB2
print(f"\r  done: {rb_count} blocks → {len(readable_pages):,} pages  {time.time()-t0:.0f}s\n")

def rf64(va):
    d = vm_mem.read_virt(CR3, va, 8)
    if not d: return None
    v, = struct.unpack('<d', d)
    return v if math.isfinite(v) else None

def ang_delta(a, b):
    if a is None or b is None: return 0.0
    d = abs(a - b) % 360.0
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

def read_dirty_raw(dirty, label):
    raw = {}
    t0 = time.time()
    n = len(dirty)
    for i, va in enumerate(dirty):
        if i % 5000 == 0:
            sys.stdout.write(f"\r  {label}: {i}/{n}  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        r = vm_mem.read_virt(CR3, va, PAGE)
        if r: raw[va] = r
    sys.stdout.write(f"\r  {label}: done — {len(raw):,} pages  {time.time()-t0:.0f}s\n")
    return raw

def compare_pages_still(raw_x, raw_y, thresh):
    """Return set of page VAs where ALL f32/f64 in page changed < thresh."""
    stable_f32 = {}  # addr → value in Y
    stable_f64 = {}

    for pva in raw_y:
        if pva not in raw_x: continue
        rx, ry = raw_x[pva], raw_y[pva]
        if USE_NP:
            ax = np.frombuffer(rx, dtype=np.float32)
            ay = np.frombuffer(ry, dtype=np.float32)
            with np.errstate(invalid='ignore'):
                d = np.abs(ay - ax) % 360.0
                d = np.minimum(d, 360.0 - d)
                mask = (np.isfinite(ax) & np.isfinite(ay) &
                        (np.abs(ay) > 0.01) & (np.abs(ay) <= 360.0) & (d < thresh))
            for idx in np.nonzero(mask)[0]:
                stable_f32[pva + int(idx)*4] = float(ay[idx])

            ax64 = np.frombuffer(rx, dtype=np.float64)
            ay64 = np.frombuffer(ry, dtype=np.float64)
            with np.errstate(invalid='ignore'):
                d64 = np.abs(ay64 - ax64) % 360.0
                d64 = np.minimum(d64, 360.0 - d64)
                mask64 = (np.isfinite(ax64) & np.isfinite(ay64) &
                          (np.abs(ay64) > 0.01) & (np.abs(ay64) <= 360.0) & (d64 < thresh))
            for idx in np.nonzero(mask64)[0]:
                stable_f64[pva + int(idx)*8] = float(ay64[idx])
        else:
            n32 = len(rx) // 4
            for j in range(n32):
                off = j * 4
                vx, = struct.unpack_from('<f', rx, off)
                vy, = struct.unpack_from('<f', ry, off)
                if not (math.isfinite(vx) and math.isfinite(vy)): continue
                if abs(vy) <= 0.01 or abs(vy) > 360: continue
                if ang_delta(vx, vy) < thresh:
                    stable_f32[pva + off] = vy
            n64 = len(rx) // 8
            for j in range(n64):
                off = j * 8
                vx, = struct.unpack_from('<d', rx, off)
                vy, = struct.unpack_from('<d', ry, off)
                if not (math.isfinite(vx) and math.isfinite(vy)): continue
                if abs(vy) <= 0.01 or abs(vy) > 360: continue
                if ang_delta(vx, vy) < thresh:
                    stable_f64[pva + off] = vy
    return stable_f32, stable_f64

def compare_pages_moved(stable_f32, stable_f64, raw_z, thresh):
    """From stable addresses, keep those that changed >thresh in raw_z."""
    # Build page index
    by_page_f32 = {}
    for addr, vx in stable_f32.items():
        pva = addr & ~(PAGE-1)
        by_page_f32.setdefault(pva, []).append((addr & (PAGE-1), vx))
    by_page_f64 = {}
    for addr, vx in stable_f64.items():
        pva = addr & ~(PAGE-1)
        by_page_f64.setdefault(pva, []).append((addr & (PAGE-1), vx))

    surv_f32 = {}
    surv_f64 = {}
    for pva, rz in raw_z.items():
        for off, vx in by_page_f32.get(pva, []):
            if off + 4 > len(rz): continue
            vz, = struct.unpack_from('<f', rz, off)
            if not math.isfinite(vz): continue
            if ang_delta(vx, vz) >= thresh:
                surv_f32[pva + off] = vz
        for off, vx in by_page_f64.get(pva, []):
            if off + 8 > len(rz): continue
            vz, = struct.unpack_from('<d', rz, off)
            if not math.isfinite(vz): continue
            if ang_delta(vx, vz) >= thresh:
                surv_f64[pva + off] = vz
    return surv_f32, surv_f64

def countdown(msg, secs):
    for i in range(secs, 0, -1):
        sys.stdout.write(f"\r  {msg}  {i}s…  ")
        sys.stdout.flush()
        time.sleep(1)
    print(f"\r  {msg}  → GO!                    ")

fmt = lambda v: f"{v:+9.3f}" if v is not None else "      N/A"

# ── Phase 1: baseline ─────────────────────────────────────────────────────────
print(f"Pitch: {fmt(rf64(PITCH_VA))}°\n")
input("Phase 1 — HOLD COMPLETELY STILL. Press Enter… ")
snap1 = hash_all("baseline")

# ── Phase 2: spin left → find dirty pages ─────────────────────────────────────
print()
countdown("Phase 2 — Spin LEFT PAST 90° then STOP — hashing in:", 5)
snap2 = hash_all("spin-left")
dirty = [va for va in snap2 if va in snap1 and snap1[va] != snap2[va]]
print(f"  {len(dirty):,} dirty pages\n")
del snap1, snap2

if not dirty:
    sys.exit("[!] 0 dirty pages")

# ── Phase 3a: hold still, snap X ──────────────────────────────────────────────
countdown("Phase 3a — HOLD STILL (5s) — snapping X in:", 5)
time.sleep(2)
raw_x = read_dirty_raw(dirty, "snap-X")

# ── Phase 3b: keep holding still, snap Y ──────────────────────────────────────
countdown("Phase 3b — KEEP STILL (5 more seconds) — snapping Y in:", 5)
time.sleep(2)
raw_y = read_dirty_raw(dirty, "snap-Y")

print(f"\n  Applying strict still filter (|X-Y| < {STILL_STRICT}°)…")
stable_f32, stable_f64 = compare_pages_still(raw_x, raw_y, STILL_STRICT)
del raw_x, raw_y
print(f"  → {len(stable_f32):,} f32  +  {len(stable_f64):,} f64 stable\n")

if not stable_f32 and not stable_f64:
    sys.exit("[!] 0 stable — hold completely still in phases 3a/3b (no mouse movement at all)")

# ── Phase 4: spin right → snap Z → keep changed >91° ─────────────────────────
countdown("Phase 4 — Spin RIGHT PAST 90° then STOP — snapping Z in:", 5)
time.sleep(5)
raw_z = read_dirty_raw(dirty, "snap-Z")

print(f"\n  Applying move filter (|X-Z| > {MIN_DELTA}°)…")
surv_f32, surv_f64 = compare_pages_moved(stable_f32, stable_f64, raw_z, MIN_DELTA)
del raw_z, stable_f32, stable_f64
print(f"  → {len(surv_f32):,} f32  +  {len(surv_f64):,} f64 changed >{MIN_DELTA}°\n")

all_surv = {**surv_f32, **surv_f64}
if not all_surv:
    sys.exit("[!] 0 survivors — spin more than 90° in phase 4")

# save to file for debugging
with open('/tmp/fortnite_yaw_cands.txt', 'w') as f:
    for va in sorted(all_surv):
        kind = 'f64' if va in surv_f64 else 'f32'
        f.write(f"{kind} {hex(va)} {all_surv[va]:+.4f}\n")
print(f"  Saved candidates to /tmp/fortnite_yaw_cands.txt\n")

def rv(va):
    is64 = va in surv_f64
    d = vm_mem.read_virt(CR3, va, 8 if is64 else 4)
    if not d: return None
    v, = struct.unpack('<d' if is64 else '<f', d)
    return v if math.isfinite(v) else None

# ── Refine rounds until ≤ 15 survivors ────────────────────────────────────────
rnd = 0
while len(all_surv) > 15 and rnd < 4:
    rnd += 1
    print(f"[{len(all_surv)} survivors — running refinement round {rnd}]")
    countdown(f"  Spin LEFT >90° then STOP — in:", 5)
    time.sleep(5)
    snap_pre = {va: rv(va) for va in all_surv}

    countdown(f"  HOLD STILL 3s — in:", 3)
    time.sleep(3)
    snap_still = {va: rv(va) for va in all_surv}
    # still check
    still_ok = {va for va in snap_pre
                if snap_pre[va] is not None and snap_still[va] is not None
                and ang_delta(snap_pre[va], snap_still[va]) < STILL_STRICT}

    countdown(f"  Spin RIGHT >90° then STOP — in:", 5)
    time.sleep(5)
    next_surv = {}
    for va in still_ok:
        v0 = snap_still[va]
        v = rv(va)
        if v is not None and ang_delta(v0, v) >= MIN_DELTA:
            next_surv[va] = v
    print(f"  → {len(next_surv)} survivors\n")
    if next_surv:
        all_surv = next_surv
        surv_f64 = {va: v for va, v in all_surv.items() if va in surv_f64}

# ── Print results ─────────────────────────────────────────────────────────────
print("=" * 70)
for va in sorted(all_surv):
    kind = 'f64' if va in surv_f64 else 'f32'
    dist_mb = (va - PITCH_VA) / (1024 * 1024)
    print(f"  [{kind}] {hex(va):24s}  = {all_surv[va]:+.3f}°  ({dist_mb:+.1f} MB from pitch)")
print("=" * 70)
print(f"  Total: {len(all_surv)}\n")

# ── Live watch — clean multi-line display ─────────────────────────────────────
print("[WATCH] Spin left/right slowly — watch which value tracks. Ctrl+C to stop.\n")
watch = sorted(all_surv)[:20]

try:
    while True:
        p = rf64(PITCH_VA)
        print(f"\033[2K  pitch = {fmt(p)}°")
        for va in watch:
            v = rv(va)
            kind = 'f64' if va in surv_f64 else 'f32'
            dist_mb = (va - PITCH_VA) / (1024 * 1024)
            print(f"\033[2K  [{kind}] {hex(va):22s}  {fmt(v)}°  ({dist_mb:+.1f}MB)")
        print(f"\033[{len(watch)+2}A", end='')
        time.sleep(0.2)
except KeyboardInterrupt:
    pass

print(f"\n\n\nYaw VA (hex): ", end='', flush=True)
ans = input().strip()
if ans:
    va = int(ans, 16)
    with open('/tmp/fortnite_yaw_va.txt', 'w') as f: f.write(hex(va))
    dist_mb = (va - PITCH_VA) / (1024 * 1024)
    print(f"Saved yaw → {hex(va)}  ({dist_mb:+.1f} MB from pitch)  current={fmt(rv(va))}°")
