#!/usr/bin/env python3
"""
scan_simple.py — Cheat Engine style: scan → move → rescan → still → rescan.

No automatic timing. You control each phase with Enter.
Works for pitch OR yaw — just move the camera the right way.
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
print(f"CR3={hex(CR3)}  numpy={'yes' if USE_NP else 'no'}\n")

PAGE = 0x1000
MB2  = 2 * 1024 * 1024

# ── build readable page list (same 2MB probe as before) ───────────────────────
def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def walk(cr3):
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
                if e2 and (e2 & 1):
                    if run is None: run = (i4 << 39) | (i3 << 30) | (i2 << 21)
                    cnt += 1
                else:
                    if run: regions.append((run, cnt << 21)); run = None; cnt = 0
            if run: regions.append((run, cnt << 21))
    return regions

print("Building readable page list…")
regions = walk(CR3)
n_blocks = sum(s // MB2 for _, s in regions)
pages = []
t0 = time.time()
done = rb = 0
for base, size in regions:
    b = base
    while b < base + size:
        if vm_mem.read_virt(CR3, b, 4) is not None:
            rb += 1
            for off in range(0, MB2, PAGE):
                va = b + off
                if vm_mem.read_virt(CR3, va, 4) is not None:
                    pages.append(va)
        done += 1
        if done % 10000 == 0:
            sys.stdout.write(f"\r  {done:,}/{n_blocks:,}  pages={len(pages):,}  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        b += MB2
print(f"\r  {len(pages):,} readable pages  {time.time()-t0:.0f}s\n")

# ── CRC hash ──────────────────────────────────────────────────────────────────
def crc_all(label):
    n = len(pages)
    h = {}
    t0 = time.time()
    for i, va in enumerate(pages):
        if i % 50000 == 0:
            sys.stdout.write(f"\r  {label}: {i*100//n}%  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        raw = vm_mem.read_virt(CR3, va, PAGE)
        if raw: h[va] = zlib.crc32(raw)
    sys.stdout.write(f"\r  {label}: done — {len(h):,} pages  {time.time()-t0:.0f}s\n")
    return h

def read_pages(vas, label):
    out = {}
    t0 = time.time(); n = len(vas)
    for i, va in enumerate(vas):
        if i % 5000 == 0:
            sys.stdout.write(f"\r  {label}: {i}/{n}  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        r = vm_mem.read_virt(CR3, va, PAGE)
        if r: out[va] = r
    sys.stdout.write(f"\r  {label}: {len(out):,} pages  {time.time()-t0:.0f}s\n")
    return out

def compare(raw_a, raw_b, changed=True, thresh=1.0):
    """
    For each page pair, find f32 addresses that changed (or stayed same).
    Returns {addr: value_in_b}
    """
    out_f32 = {}
    out_f64 = {}
    for pva in raw_b:
        if pva not in raw_a: continue
        ra, rb = raw_a[pva], raw_b[pva]
        if USE_NP:
            aa = np.frombuffer(ra, dtype=np.float32)
            ab = np.frombuffer(rb, dtype=np.float32)
            with np.errstate(invalid='ignore'):
                d = np.abs(ab - aa)
                fin = np.isfinite(aa) & np.isfinite(ab)
                rng = (np.abs(ab) > 0.01) & (np.abs(ab) <= 360.0)
                if changed:
                    mask = fin & rng & (d >= thresh)
                else:
                    mask = fin & rng & (d < thresh)
            for idx in np.nonzero(mask)[0]:
                out_f32[pva + int(idx)*4] = float(ab[idx])

            aa64 = np.frombuffer(ra, dtype=np.float64)
            ab64 = np.frombuffer(rb, dtype=np.float64)
            with np.errstate(invalid='ignore'):
                d64 = np.abs(ab64 - aa64)
                fin64 = np.isfinite(aa64) & np.isfinite(ab64)
                rng64 = (np.abs(ab64) > 0.01) & (np.abs(ab64) <= 360.0)
                if changed:
                    mask64 = fin64 & rng64 & (d64 >= thresh)
                else:
                    mask64 = fin64 & rng64 & (d64 < thresh)
            for idx in np.nonzero(mask64)[0]:
                out_f64[pva + int(idx)*8] = float(ab64[idx])
        else:
            for j in range(len(ra)//4):
                off = j*4
                va, vb = struct.unpack_from('<f',ra,off)[0], struct.unpack_from('<f',rb,off)[0]
                if not (math.isfinite(va) and math.isfinite(vb)): continue
                if abs(vb) < 0.01 or abs(vb) > 360: continue
                d = abs(vb - va)
                if (changed and d >= thresh) or (not changed and d < thresh):
                    out_f32[pva+off] = vb
            for j in range(len(ra)//8):
                off = j*8
                va, vb = struct.unpack_from('<d',ra,off)[0], struct.unpack_from('<d',rb,off)[0]
                if not (math.isfinite(va) and math.isfinite(vb)): continue
                if abs(vb) < 0.01 or abs(vb) > 360: continue
                d = abs(vb - va)
                if (changed and d >= thresh) or (not changed and d < thresh):
                    out_f64[pva+off] = vb
    return out_f32, out_f64

def filter_by_cands(cands_f32, cands_f64, raw_a, raw_b, changed=True, thresh=1.0):
    """Re-check only known candidate addresses."""
    by32 = {}
    for addr in cands_f32:
        by32.setdefault(addr & ~(PAGE-1), []).append(addr & (PAGE-1))
    by64 = {}
    for addr in cands_f64:
        by64.setdefault(addr & ~(PAGE-1), []).append(addr & (PAGE-1))

    out_f32, out_f64 = {}, {}
    for pva in raw_b:
        if pva not in raw_a: continue
        ra, rb = raw_a[pva], raw_b[pva]
        for off in by32.get(pva, []):
            if off+4 > len(ra): continue
            va = struct.unpack_from('<f', ra, off)[0]
            vb = struct.unpack_from('<f', rb, off)[0]
            if not (math.isfinite(va) and math.isfinite(vb)): continue
            d = abs(vb - va)
            if (changed and d >= thresh) or (not changed and d < thresh):
                out_f32[pva+off] = vb
        for off in by64.get(pva, []):
            if off+8 > len(ra): continue
            va = struct.unpack_from('<d', ra, off)[0]
            vb = struct.unpack_from('<d', rb, off)[0]
            if not (math.isfinite(va) and math.isfinite(vb)): continue
            d = abs(vb - va)
            if (changed and d >= thresh) or (not changed and d < thresh):
                out_f64[pva+off] = vb
    return out_f32, out_f64

fmt = lambda v: f"{v:+9.3f}" if v is not None else "      N/A"

def rv(va, is64):
    d = vm_mem.read_virt(CR3, va, 8 if is64 else 4)
    if not d: return None
    v, = struct.unpack('<d' if is64 else '<f', d)
    return v if math.isfinite(v) else None

# ═══════════════════════════════════════════════════════════════
print("=" * 60)
print("  PHASE 1 — Baseline scan")
print("=" * 60)
input("  Hold STILL. Press Enter to start… ")
crc1 = crc_all("baseline")

print()
print("=" * 60)
print("  PHASE 2 — Move camera, then press Enter")
print("  (look up/down for pitch  OR  spin left/right for yaw)")
print("=" * 60)
input("  Move camera NOW, then press Enter… ")
crc2 = crc_all("after-move-1")
dirty = [va for va in crc2 if va in crc1 and crc1[va] != crc2[va]]
print(f"  {len(dirty):,} dirty pages\n")
del crc1, crc2

if not dirty:
    sys.exit("[!] 0 dirty pages — was Fortnite focused?")

print("  Reading dirty pages (snap A)…")
raw_A = read_pages(dirty, "snap-A")

print()
print("=" * 60)
print("  PHASE 3 — Hold STILL, then press Enter")
print("=" * 60)
input("  Hold STILL now. Press Enter when ready… ")
raw_B = read_pages(dirty, "snap-B")

print("  Finding stable values (unchanged A→B)…")
sf32, sf64 = compare(raw_A, raw_B, changed=False, thresh=0.5)
del raw_A
print(f"  → {len(sf32):,} f32  +  {len(sf64):,} f64 stable\n")

if not sf32 and not sf64:
    sys.exit("[!] 0 stable values — hold mouse completely still in phase 3")

print()
print("=" * 60)
print("  PHASE 4 — Move camera again, then press Enter")
print("=" * 60)
input("  Move camera NOW, then press Enter… ")
raw_C = read_pages(dirty, "snap-C")

print("  Finding changed values (changed B→C among stable set)…")
cf32, cf64 = filter_by_cands(sf32, sf64, raw_B, raw_C, changed=True, thresh=1.0)
del raw_B, raw_C, sf32, sf64
print(f"  → {len(cf32):,} f32  +  {len(cf64):,} f64 survived\n")

all_cands = {**cf32, **cf64}
if not all_cands:
    sys.exit("[!] 0 survivors — move more in phase 4 (bigger mouse movement)")

print("=" * 60)
for va in sorted(all_cands)[:50]:
    kind = 'f64' if va in cf64 else 'f32'
    print(f"  [{kind}] {hex(va):22s}  {all_cands[va]:+9.3f}°")
if len(all_cands) > 50:
    print(f"  … and {len(all_cands)-50} more")
print(f"  Total: {len(all_cands)}")
print("=" * 60)

# ── extra rounds ──────────────────────────────────────────────────────────────
rnd = 0
while len(all_cands) > 10 and rnd < 6:
    rnd += 1
    action = "still" if rnd % 2 == 1 else "move camera"
    changed = (rnd % 2 == 0)
    thresh = 0.3 if not changed else 1.0
    print(f"\n[Round {rnd+1}: {action}]")
    input(f"  {action.upper()} then press Enter… ")

    raw_prev = {pva: vm_mem.read_virt(CR3, pva, PAGE)
                for pva in set(a & ~(PAGE-1) for a in all_cands)
                if vm_mem.read_virt(CR3, pva & ~(PAGE-1), 4) is not None}
    input(f"  Wait a moment. Press Enter to sample… ")
    raw_next = {pva: vm_mem.read_virt(CR3, pva, PAGE)
                for pva in raw_prev if vm_mem.read_virt(CR3, pva, 4) is not None}

    nf32, nf64 = filter_by_cands(cf32, cf64, raw_prev, raw_next, changed=changed, thresh=thresh)
    nxt = {**nf32, **nf64}
    print(f"  → {len(nxt)} survivors")
    if nxt:
        all_cands = nxt
        cf32 = {va: v for va, v in all_cands.items() if va in cf32}
        cf64 = {va: v for va, v in all_cands.items() if va in cf64}

# ── live watch ────────────────────────────────────────────────────────────────
print("\n[WATCH] Move camera. Ctrl+C to stop.\n")
watch = sorted(all_cands)[:20]
try:
    while True:
        for va in watch:
            is64 = va in cf64
            v = rv(va, is64)
            kind = 'f64' if is64 else 'f32'
            print(f"\033[2K  [{kind}] {hex(va):22s}  {fmt(v)}°")
        print(f"\033[{len(watch)+1}A", end='', flush=True)
        time.sleep(0.2)
except KeyboardInterrupt:
    pass

print(f"\n\n\nEnter VA to save (hex, or press Enter to skip): ", end='', flush=True)
ans = input().strip()
if ans:
    va = int(ans, 16)
    fname = '/tmp/fortnite_pitch_va.txt' if input("pitch or yaw? (p/y): ").strip().lower() == 'p' \
            else '/tmp/fortnite_yaw_va.txt'
    with open(fname, 'w') as f: f.write(hex(va))
    print(f"Saved → {hex(va)} → {fname}")
