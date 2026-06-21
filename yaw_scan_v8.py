#!/usr/bin/env python3
"""
yaw_scan_v8.py — Targeted yaw scan: ONLY the same PML4 region as pitch.

Key insight: pitch is at 0x67388e6b8be8 → PML4 index 0xCE → VA range
0x670000000000–0x67FFFFFFFFFF. Yaw lives in the same heap pool (same as
every previous session where both were in the same 0x7fe8... range).

Instead of scanning all 3.1M pages (entire process), we only scan the
~300K-1M pages in PML4[0xCE]. False positives from other regions (physics
in 0x7fe7..., shadow cameras in 0x44...) are automatically excluded.

Same filtering logic as v7:
  1. CRC baseline (still)
  2. Spin LEFT >90° → dirty pages
  3. Snapshot X (raw, after spin stops)
  4. Hold STILL → snapshot Y (raw, 5s later)
  5. Strict still filter: |X-Y| < 0.5° (kills oscillating data)
  6. Spin RIGHT >90° → snapshot Z
  7. Move filter: |X-Z| > 91°
  8. Clean multi-line live watch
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

PITCH_VA     = int(open('/tmp/fortnite_pitch_va.txt').read().strip(), 16)
PML4_IDX     = (PITCH_VA >> 39) & 0xFF
SCAN_START   = PML4_IDX << 39
SCAN_END     = SCAN_START + (1 << 39) - 1
PAGE         = 0x1000
MB2          = 2 * 1024 * 1024
MIN_DELTA    = 91.0
STILL_THRESH = 0.5

print(f"[+] CR3={hex(CR3)}  numpy={'yes' if USE_NP else 'no'}")
print(f"[+] pitch_va={hex(PITCH_VA)}  PML4[{hex(PML4_IDX)}]")
print(f"[+] Scan range: {hex(SCAN_START)}–{hex(SCAN_END)}  (512GB)\n")

def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def walk_pml4_entry(cr3, i4):
    """Walk a single PML4 entry and return all present 2MB regions."""
    regions = []
    pml4 = cr3 & 0x000FFFFFFFFFF000
    e4 = read64(pml4 + i4 * 8)
    if not e4 or not (e4 & 1): return regions
    pdpt = e4 & 0x000FFFFFFFFFF000
    if not pa_ok(pdpt): return regions
    for i3 in range(512):
        e3 = read64(pdpt + i3 * 8)
        if not e3 or not (e3 & 1): continue
        if e3 & (1 << 7):   # 1GB huge page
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

print(f"Walking PML4[{hex(PML4_IDX)}]…")
regions = walk_pml4_entry(CR3, PML4_IDX)
n_blocks = sum(s // MB2 for _, s in regions)
total_mb = sum(s for _, s in regions) // (1024*1024)
print(f"  {len(regions)} regions  {total_mb} MB virtual  {n_blocks:,} × 2MB blocks\n")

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
        if probed % 2000 == 0:
            sys.stdout.write(f"\r  {probed:,}/{n_blocks:,}  pages={len(readable_pages):,}  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        block += MB2
print(f"\r  done: {rb_count} readable blocks → {len(readable_pages):,} pages  {time.time()-t0:.0f}s\n")

if not readable_pages:
    sys.exit("[!] No readable pages in PML4[0xCE] — is pitch VA still valid?")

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
        if i % 20000 == 0:
            sys.stdout.write(f"\r  {label}: {i*100//n}%  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        raw = vm_mem.read_virt(CR3, va, PAGE)
        if raw: h[va] = zlib.crc32(raw)
    sys.stdout.write(f"\r  {label}: done — {len(h):,} pages  {time.time()-t0:.0f}s\n")
    return h

def snap_raw(vas, label):
    raw = {}
    t0 = time.time()
    n = len(vas)
    for i, va in enumerate(vas):
        if i % 2000 == 0:
            sys.stdout.write(f"\r  {label}: {i}/{n}  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        r = vm_mem.read_virt(CR3, va, PAGE)
        if r: raw[va] = r
    sys.stdout.write(f"\r  {label}: {len(raw):,} pages  {time.time()-t0:.0f}s\n")
    return raw

def filter_still(rx, ry, thresh):
    sf32, sf64 = {}, {}
    for pva in ry:
        if pva not in rx: continue
        rb, rc = rx[pva], ry[pva]
        if USE_NP:
            ab = np.frombuffer(rb, dtype=np.float32)
            ac = np.frombuffer(rc, dtype=np.float32)
            with np.errstate(invalid='ignore'):
                d = np.abs(ac - ab) % 360.0
                d = np.minimum(d, 360.0 - d)
                m = np.isfinite(ab) & np.isfinite(ac) & (np.abs(ac) > 0.01) & (np.abs(ac) <= 360.0) & (d < thresh)
            for idx in np.nonzero(m)[0]:
                sf32[pva + int(idx)*4] = float(ac[idx])
            ab64 = np.frombuffer(rb, dtype=np.float64)
            ac64 = np.frombuffer(rc, dtype=np.float64)
            with np.errstate(invalid='ignore'):
                d64 = np.abs(ac64 - ab64) % 360.0
                d64 = np.minimum(d64, 360.0 - d64)
                m64 = np.isfinite(ab64) & np.isfinite(ac64) & (np.abs(ac64) > 0.01) & (np.abs(ac64) <= 360.0) & (d64 < thresh)
            for idx in np.nonzero(m64)[0]:
                sf64[pva + int(idx)*8] = float(ac64[idx])
        else:
            for j in range(len(rb)//4):
                off = j*4
                vb, = struct.unpack_from('<f', rb, off)
                vc, = struct.unpack_from('<f', rc, off)
                if math.isfinite(vb) and math.isfinite(vc) and 0.01 < abs(vc) <= 360.0:
                    if ang_delta(vb, vc) < thresh:
                        sf32[pva+off] = vc
            for j in range(len(rb)//8):
                off = j*8
                vb, = struct.unpack_from('<d', rb, off)
                vc, = struct.unpack_from('<d', rc, off)
                if math.isfinite(vb) and math.isfinite(vc) and 0.01 < abs(vc) <= 360.0:
                    if ang_delta(vb, vc) < thresh:
                        sf64[pva+off] = vc
    return sf32, sf64

def filter_moved(sf32, sf64, rz, thresh):
    by32 = {}
    for addr, v in sf32.items():
        by32.setdefault(addr & ~(PAGE-1), []).append((addr & (PAGE-1), v))
    by64 = {}
    for addr, v in sf64.items():
        by64.setdefault(addr & ~(PAGE-1), []).append((addr & (PAGE-1), v))
    out32, out64 = {}, {}
    for pva, rd in rz.items():
        for off, vx in by32.get(pva, []):
            if off+4 > len(rd): continue
            vz, = struct.unpack_from('<f', rd, off)
            if math.isfinite(vz) and ang_delta(vx, vz) >= thresh:
                out32[pva+off] = vz
        for off, vx in by64.get(pva, []):
            if off+8 > len(rd): continue
            vz, = struct.unpack_from('<d', rd, off)
            if math.isfinite(vz) and ang_delta(vx, vz) >= thresh:
                out64[pva+off] = vz
    return out32, out64

def countdown(msg, secs):
    for i in range(secs, 0, -1):
        sys.stdout.write(f"\r  {msg}  {i}s…  "); sys.stdout.flush(); time.sleep(1)
    print(f"\r  {msg}  → GO!                    ")

fmt = lambda v: f"{v:+9.3f}" if v is not None else "      N/A"

# ── Phase 1: baseline ─────────────────────────────────────────────────────────
p = rf64(PITCH_VA)
print(f"Pitch sanity: {fmt(p)}°")
if p is None:
    sys.exit("[!] Pitch VA invalid — re-run pitch_scan_v4.py first")
input("\nPhase 1 — HOLD STILL. Press Enter… ")
snap1 = hash_all("baseline")

# ── Phase 2: spin left ────────────────────────────────────────────────────────
print()
countdown("Phase 2 — Spin LEFT PAST 90° then STOP — hashing in:", 5)
snap2 = hash_all("spin-left")
dirty = [va for va in snap2 if va in snap1 and snap1[va] != snap2[va]]
print(f"  {len(dirty):,} dirty pages  (out of {len(readable_pages):,} total in PML4[{hex(PML4_IDX)}])\n")
del snap1, snap2

if not dirty:
    sys.exit("[!] 0 dirty pages — was game focused while spinning?")

# ── Phase 3: snapshot X → still → snapshot Y ─────────────────────────────────
countdown("Phase 3a — STOP and HOLD STILL — snapping X in:", 3)
time.sleep(2)
raw_x = snap_raw(dirty, "snap-X")

countdown("Phase 3b — KEEP STILL — snapping Y in:", 5)
time.sleep(2)
raw_y = snap_raw(dirty, "snap-Y")

print(f"\n  Still filter (|X-Y| < {STILL_THRESH}°)…")
sf32, sf64 = filter_still(raw_x, raw_y, STILL_THRESH)
del raw_x, raw_y
print(f"  → {len(sf32):,} f32  +  {len(sf64):,} f64 stable\n")

if not sf32 and not sf64:
    sys.exit("[!] 0 stable — hold completely still (no mouse, no movement)")

# ── Phase 4: spin right → snapshot Z → move filter ───────────────────────────
countdown("Phase 4 — Spin RIGHT PAST 90° then STOP — snapping Z in:", 5)
time.sleep(5)
raw_z = snap_raw(dirty, "snap-Z")

print(f"\n  Move filter (|X-Z| > {MIN_DELTA}°)…")
out32, out64 = filter_moved(sf32, sf64, raw_z, MIN_DELTA)
del raw_z, sf32, sf64
print(f"  → {len(out32):,} f32  +  {len(out64):,} f64 survived\n")

all_surv = {**out32, **out64}
if not all_surv:
    sys.exit("[!] 0 survivors — spin more aggressively (need >91° total)")

# save candidates
with open('/tmp/fortnite_yaw_cands.txt', 'w') as f:
    for va in sorted(all_surv):
        kind = 'f64' if va in out64 else 'f32'
        f.write(f"{kind} {hex(va)} {all_surv[va]:+.4f}\n")

# ── Print ─────────────────────────────────────────────────────────────────────
print("=" * 65)
for va in sorted(all_surv):
    kind = 'f64' if va in out64 else 'f32'
    dist = (va - PITCH_VA) / (1024*1024)
    print(f"  [{kind}] {hex(va):22s}  {all_surv[va]:+9.3f}°  ({dist:+.1f} MB from pitch)")
print("=" * 65)
print(f"  {len(all_surv)} candidates  (saved to /tmp/fortnite_yaw_cands.txt)\n")

def rv(va):
    d = vm_mem.read_virt(CR3, va, 8 if va in out64 else 4)
    if not d: return None
    v, = struct.unpack('<d' if va in out64 else '<f', d)
    return v if math.isfinite(v) else None

# ── Extra refinement rounds ───────────────────────────────────────────────────
rnd = 0
while len(all_surv) > 10 and rnd < 4:
    rnd += 1
    print(f"[{len(all_surv)} survivors — refinement round {rnd}]")
    countdown("  Spin LEFT >90° — stop — in:", 4); time.sleep(4)
    pre = {va: rv(va) for va in all_surv}
    countdown("  HOLD STILL — in:", 3); time.sleep(3)
    still = {va: rv(va) for va in all_surv}
    countdown("  Spin RIGHT >90° — stop — in:", 4); time.sleep(4)
    nxt = {}
    for va, v0 in still.items():
        if v0 is None or pre[va] is None: continue
        if ang_delta(pre[va], v0) >= 0.5: continue   # not still enough
        v = rv(va)
        if v is not None and ang_delta(v0, v) >= MIN_DELTA:
            nxt[va] = v
    print(f"  → {len(nxt)} survivors\n")
    if nxt:
        all_surv = nxt
        out64 = {va: v for va, v in all_surv.items() if va in out64}

# ── Live watch ────────────────────────────────────────────────────────────────
watch = sorted(all_surv)[:15]
print("[WATCH] Spin left/right. Ctrl+C when identified.\n")
try:
    while True:
        p = rf64(PITCH_VA)
        print(f"\033[2K  pitch  {hex(PITCH_VA)}  {fmt(p)}°")
        for va in watch:
            v = rv(va)
            kind = 'f64' if va in out64 else 'f32'
            dist = (va - PITCH_VA) / (1024*1024)
            print(f"\033[2K  [{kind}] {hex(va):22s}  {fmt(v)}°  ({dist:+.1f}MB)")
        print(f"\033[{len(watch)+2}A", end='', flush=True)
        time.sleep(0.2)
except KeyboardInterrupt:
    pass

print(f"\n\n\nYaw VA (hex): ", end='', flush=True)
ans = input().strip()
if ans:
    va = int(ans, 16)
    with open('/tmp/fortnite_yaw_va.txt', 'w') as f: f.write(hex(va))
    dist = (va - PITCH_VA) / (1024*1024)
    print(f"Saved yaw → {hex(va)}  ({dist:+.1f} MB from pitch)")
