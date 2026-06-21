#!/usr/bin/env python3
"""
yaw_scan_v6.py — World yaw, fixed None crash from v5 + zero-value filter.

v5 bug: second spin round called ang_delta(None, v) when read_virt returned None.
v6 fix: None guards everywhere + filter out 0.000° survivors (not real yaw).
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

PITCH_VA  = 0x67388e6b8be8
PAGE      = 0x1000
MB2       = 2 * 1024 * 1024
MIN_DELTA = 91.0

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

def rv(va, is64):
    d = vm_mem.read_virt(CR3, va, 8 if is64 else 4)
    if not d: return None
    v, = struct.unpack('<d' if is64 else '<f', d)
    return v if math.isfinite(v) else None

def rf64(va):
    return rv(va, True)

def ang_delta(a, b):
    if a is None or b is None: return 0.0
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

def countdown(msg, secs):
    for i in range(secs, 0, -1):
        sys.stdout.write(f"\r  {msg}  {i}s…  ")
        sys.stdout.flush()
        time.sleep(1)
    print(f"\r  {msg}  → GO!                    ")

fmt = lambda v: f"{v:+9.3f}" if v is not None else "      N/A"

# ── Phase 1 ───────────────────────────────────────────────────────────────────
print(f"Pitch check: {fmt(rf64(PITCH_VA))}°\n")
input("Phase 1 — Hold STILL. Press Enter… ")
snap1 = hash_all("baseline")

# ── Phase 2: spin left ────────────────────────────────────────────────────────
print()
countdown("Phase 2 — Spin LEFT PAST 90° then HOLD — hashing in:", 5)
snap2 = hash_all("spin-left")
dirty = [va for va in snap2 if va in snap1 and snap1[va] != snap2[va]]
print(f"  {len(dirty):,} dirty pages\n")
del snap1, snap2

if not dirty:
    sys.exit("[!] 0 dirty pages")

# ── Phase 3: snapshot B ───────────────────────────────────────────────────────
print("Reading snapshot B (dirty pages after spin-left)…")
raw_b = {}
t0 = time.time()
for i, va in enumerate(dirty):
    if i % 5000 == 0:
        sys.stdout.write(f"\r  {i}/{len(dirty)}  {time.time()-t0:.0f}s  ")
        sys.stdout.flush()
    raw = vm_mem.read_virt(CR3, va, PAGE)
    if raw:
        raw_b[va] = raw
print(f"\r  done — {len(raw_b):,} pages  {sum(len(v) for v in raw_b.values())//1024//1024} MB\n")

# ── Phase 4: spin right, compare B vs D ──────────────────────────────────────
countdown("Phase 4 — Spin RIGHT PAST 90° then HOLD — comparing in:", 5)
time.sleep(5)

print("  Comparing B vs D  (delta >91°, skip zeros)…")
surv_f32 = {}
surv_f64 = {}
t0 = time.time()
n = len(raw_b)

for i, (pva, rb) in enumerate(raw_b.items()):
    if i % 5000 == 0:
        sys.stdout.write(f"\r  {i}/{n}  f32={len(surv_f32):,}  f64={len(surv_f64):,}  {time.time()-t0:.0f}s  ")
        sys.stdout.flush()
    rd = vm_mem.read_virt(CR3, pva, PAGE)
    if not rd or len(rd) != len(rb):
        continue

    if USE_NP:
        ab = np.frombuffer(rb, dtype=np.float32)
        ad = np.frombuffer(rd, dtype=np.float32)
        with np.errstate(invalid='ignore'):
            delta = np.abs(ad - ab)
            delta = np.minimum(delta, 360.0 - delta)
            mask = (np.isfinite(ab) & np.isfinite(ad) &
                    (np.abs(ad) <= 360.0) & (delta >= MIN_DELTA) &
                    (np.abs(ad) > 0.01))   # skip zero survivors
        for idx in np.nonzero(mask)[0]:
            surv_f32[pva + int(idx) * 4] = float(ad[idx])

        ab64 = np.frombuffer(rb, dtype=np.float64)
        ad64 = np.frombuffer(rd, dtype=np.float64)
        with np.errstate(invalid='ignore'):
            delta64 = np.abs(ad64 - ab64)
            delta64 = np.minimum(delta64, 360.0 - delta64)
            mask64 = (np.isfinite(ab64) & np.isfinite(ad64) &
                      (np.abs(ad64) <= 360.0) & (delta64 >= MIN_DELTA) &
                      (np.abs(ad64) > 0.01))
        for idx in np.nonzero(mask64)[0]:
            surv_f64[pva + int(idx) * 8] = float(ad64[idx])
    else:
        n32 = len(rb) // 4
        for j in range(n32):
            off = j * 4
            vb, = struct.unpack_from('<f', rb, off)
            vd, = struct.unpack_from('<f', rd, off)
            if not (math.isfinite(vb) and math.isfinite(vd)): continue
            if abs(vd) > 360 or abs(vd) < 0.01: continue
            if ang_delta(vb, vd) >= MIN_DELTA:
                surv_f32[pva + off] = vd
        n64 = len(rb) // 8
        for j in range(n64):
            off = j * 8
            vb, = struct.unpack_from('<d', rb, off)
            vd, = struct.unpack_from('<d', rd, off)
            if not (math.isfinite(vb) and math.isfinite(vd)): continue
            if abs(vd) > 360 or abs(vd) < 0.01: continue
            if ang_delta(vb, vd) >= MIN_DELTA:
                surv_f64[pva + off] = vd

print(f"\r  done — {len(surv_f32):,} f32  +  {len(surv_f64):,} f64  {time.time()-t0:.0f}s\n")

all_surv = {**surv_f32, **surv_f64}
if not all_surv:
    sys.exit("[!] 0 survivors")

print("=" * 70)
for va in sorted(all_surv):
    kind = 'f64' if va in surv_f64 else 'f32'
    dist_mb = (va - PITCH_VA) / (1024 * 1024)
    print(f"  [{kind}] {hex(va):24s}  = {all_surv[va]:+.3f}°  ({dist_mb:+.1f} MB from pitch)")
print("=" * 70)
print(f"  Total: {len(all_surv)}\n")

# ── Extra spin rounds until ≤20 survivors ─────────────────────────────────────
round_n = 0
while len(all_surv) > 20 and round_n < 3:
    round_n += 1
    countdown(f"Round {round_n+1} — Spin LEFT past 90° — snapshotting in:", 5)
    time.sleep(5)
    snap_pre = {}
    for va in all_surv:
        v = rv(va, va in surv_f64)
        if v is not None:
            snap_pre[va] = v

    countdown(f"Round {round_n+1} — Spin RIGHT past 90° — sampling in:", 5)
    time.sleep(5)
    next_surv = {}
    for va, v0 in snap_pre.items():
        v = rv(va, va in surv_f64)
        if v is not None and ang_delta(v0, v) >= MIN_DELTA:
            next_surv[va] = v
    print(f"  → {len(next_surv)} survivors after round {round_n+1}\n")
    if next_surv:
        all_surv = next_surv
        surv_f64 = {va: v for va, v in all_surv.items() if va in surv_f64}

# ── Live watch ────────────────────────────────────────────────────────────────
print("[WATCH] Spin left/right. Ctrl+C when identified.\n")
watch = sorted(all_surv)[:20]

try:
    while True:
        p = rf64(PITCH_VA)
        parts = [f"pitch={fmt(p)}°"]
        for va in watch:
            v = rv(va, va in surv_f64)
            dist_mb = (va - PITCH_VA) / (1024 * 1024)
            parts.append(f"{hex(va)}={fmt(v)}°")
        sys.stdout.write("\r  " + "  |  ".join(parts) + "   ")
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
    print(f"Saved yaw → {hex(va)}  ({dist_mb:+.1f} MB from pitch)  current={fmt(rv(va, va in surv_f64))}°")
