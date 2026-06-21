#!/usr/bin/env python3
"""
scan_v6.py — Monotonic direction filter for yaw.

Key insight: spinning LEFT = yaw strictly increases A < B < C.
             spinning RIGHT = yaw strictly decreases D > E > F.
Physics/animation values bounce around — won't pass both direction tests.

Flow:
  1. Page-level CRC narrowing with STILL/SPIN to get manageable page count
  2. Extract f32 from candidate pages
  3. Monotonic LEFT filter: 3 snapshots during continuous left spin (A<B<C)
  4. Monotonic RIGHT confirm: 2 snapshots during right spin (values decrease)
  5. Live watch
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
VMIN = -180.0
VMAX =  180.0
MONO_STEP = 3.0   # minimum degrees change per snapshot step

# ── page walk ─────────────────────────────────────────────────────────────────
def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def build_pages():
    regions = []
    pml4 = CR3 & 0x000FFFFFFFFFF000
    for i4 in range(256):
        e4 = read64(pml4 + i4 * 8)
        if not e4 or not (e4 & 1): continue
        pdpt = e4 & 0x000FFFFFFFFFF000
        if not pa_ok(pdpt): continue
        for i3 in range(512):
            e3 = read64(pdpt + i3 * 8)
            if not e3 or not (e3 & 1): continue
            if e3 & (1 << 7):
                regions.append(((i4 << 39) | (i3 << 30), 1 << 30)); continue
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

    pages = []
    n = sum(s // MB2 for _, s in regions)
    done = 0
    for base, size in regions:
        b = base
        while b < base + size:
            if vm_mem.read_virt(CR3, b, 4) is not None:
                for off in range(0, MB2, PAGE):
                    if vm_mem.read_virt(CR3, b + off, 4) is not None:
                        pages.append(b + off)
            done += 1
            if done % 10000 == 0:
                sys.stdout.write(f"\r  {done:,}/{n:,}  pages={len(pages):,}  ")
                sys.stdout.flush()
            b += MB2
    print(f"\r  {len(pages):,} readable pages      ")
    return pages

print("Building page list…")
ALL_PAGES = build_pages()

# ── helpers ───────────────────────────────────────────────────────────────────
def crc_all(pages, label):
    h = {}
    t0 = time.time(); n = len(pages)
    for i, va in enumerate(pages):
        if i % 50000 == 0:
            sys.stdout.write(f"\r  {label}: {i*100//n}%  {time.time()-t0:.0f}s  ")
            sys.stdout.flush()
        r = vm_mem.read_virt(CR3, va, PAGE)
        if r: h[va] = zlib.crc32(r)
    sys.stdout.write(f"\r  {label}: done — {len(h):,} pages  {time.time()-t0:.0f}s\n")
    return h

def crc_subset(page_list):
    return {va: zlib.crc32(r)
            for va in page_list
            for r in [vm_mem.read_virt(CR3, va, PAGE)] if r}

def extract_f32(page_list):
    cands = {}
    for pva in page_list:
        raw = vm_mem.read_virt(CR3, pva, PAGE)
        if raw is None: continue
        if USE_NP:
            arr = np.frombuffer(raw, dtype=np.float32)
            with np.errstate(invalid='ignore'):
                mask = np.isfinite(arr) & (arr >= VMIN) & (arr <= VMAX)
            for idx in np.nonzero(mask)[0]:
                cands[pva + int(idx)*4] = float(arr[idx])
        else:
            for j in range(len(raw)//4):
                off = j*4
                v, = struct.unpack_from('<f', raw, off)
                if math.isfinite(v) and VMIN <= v <= VMAX:
                    cands[pva+off] = v
    return cands

def read_cands(cands):
    out = {}
    page_cache = {}
    for addr in cands:
        pva = addr & ~(PAGE-1)
        if pva not in page_cache:
            page_cache[pva] = vm_mem.read_virt(CR3, pva, PAGE)
        raw = page_cache[pva]
        if raw is None: continue
        off = addr & (PAGE-1)
        if off+4 > len(raw): continue
        v, = struct.unpack_from('<f', raw, off)
        if math.isfinite(v) and VMIN <= v <= VMAX:
            out[addr] = v
    return out

fmt = lambda v: f"{v:+9.3f}" if v is not None else "      N/A"

def rv(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if not d: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 1 — Page-level CRC narrowing (STILL / SPIN cycles)
# ═══════════════════════════════════════════════════════════════════════════════
print("=" * 60)
print("  INITIAL SCAN — hold completely still")
print("=" * 60)
crc1 = crc_all(ALL_PAGES, "baseline")

print()
input("  SPIN left/right. Press Enter when done… ")
crc2 = crc_all(ALL_PAGES, "after-spin")

cand_pages = [va for va in crc2 if va in crc1 and crc1[va] != crc2[va]]
print(f"  {len(cand_pages):,} dirty pages\n")
del crc1, crc2

prev_crc = crc_subset(cand_pages)
rnd = 0

while len(cand_pages) > 60:
    rnd += 1
    want_change = (rnd % 2 == 0)
    action = "SPIN left/right" if want_change else "HOLD STILL"

    print(f"Page round {rnd} — {action}  [{len(cand_pages):,} pages]")
    input(f"  {action}, then press Enter… ")
    cur_crc = crc_subset(cand_pages)

    if want_change:
        kept = [va for va in cand_pages if va in cur_crc and va in prev_crc
                and cur_crc[va] != prev_crc[va]]
    else:
        kept = [va for va in cand_pages if va in cur_crc and va in prev_crc
                and cur_crc[va] == prev_crc[va]]

    print(f"  {len(cand_pages):,} → {len(kept):,}\n")
    prev_crc = cur_crc
    if kept:
        cand_pages = kept

print(f"  → {len(cand_pages)} pages. Extracting f32…")
cands = extract_f32(cand_pages)
print(f"  {len(cands):,} f32 candidates\n")

# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 2 — Monotonic LEFT filter
# Spin left continuously. Take 3 snapshots. Keep only A < B < C (each step > 3°)
# Don't spin more than ~90° total to avoid wraparound.
# ═══════════════════════════════════════════════════════════════════════════════
print("=" * 60)
print("  MONOTONIC LEFT FILTER")
print("  Spin LEFT slowly and continuously (~30° per snapshot).")
print("  World yaw must increase at every step.")
print("=" * 60)

best = dict(cands)
for attempt in range(3):
    print(f"\nLeft-spin attempt {attempt+1}:")
    input("  Start spinning LEFT slowly. Press Enter for snapshot A… ")
    snap_A = read_cands(cands)

    input("  Keep spinning LEFT. Press Enter for snapshot B… ")
    snap_B = read_cands(cands)

    input("  Keep spinning LEFT. Press Enter for snapshot C… ")
    snap_C = read_cands(cands)

    input("  STOP. Hold still. Press Enter… ")

    mono = {a: snap_C[a] for a in snap_C
            if a in snap_A and a in snap_B
            and snap_B[a] > snap_A[a] + MONO_STEP
            and snap_C[a] > snap_B[a] + MONO_STEP}

    print(f"  {len(cands):,} → {len(mono):,} monotonically increasing")
    if mono:
        cands = mono
        break
    else:
        print("  [!] 0 survivors — try spinning slower/more steadily")

# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 3 — Direction confirm: spin RIGHT, values must DECREASE
# ═══════════════════════════════════════════════════════════════════════════════
print(f"\n{'=' * 60}")
print(f"  RIGHT-SPIN CONFIRM — {len(cands)} candidates")
print(f"{'=' * 60}")

for attempt in range(3):
    print(f"\nRight-spin attempt {attempt+1}:")
    input("  Start spinning RIGHT slowly. Press Enter for snapshot D… ")
    snap_D = read_cands(cands)

    input("  Keep spinning RIGHT. Press Enter for snapshot E… ")
    snap_E = read_cands(cands)

    input("  STOP. Hold still. Press Enter… ")

    confirmed = {a: snap_E[a] for a in snap_E
                 if a in snap_D
                 and snap_D[a] > snap_E[a] + MONO_STEP}

    print(f"  {len(cands):,} → {len(confirmed):,} also decrease when spinning right")
    if confirmed:
        cands = confirmed
        break
    else:
        print("  [!] 0 confirmed — try again")

# ── Results ───────────────────────────────────────────────────────────────────
print("\n" + "=" * 60)
print("  SURVIVORS:")
for va in sorted(cands):
    print(f"  {hex(va):22s}  {cands[va]:+9.3f}°")
print(f"  Total: {len(cands)}")
print("=" * 60)

# ── Live watch ────────────────────────────────────────────────────────────────
print("\n[WATCH] Spin left/right. Ctrl+C to stop.\n")
watch = sorted(cands)
try:
    while True:
        for va in watch:
            v = rv(va)
            print(f"\033[2K  {hex(va):22s}  {fmt(v)}°")
        print(f"\033[{len(watch)+1}A", end='', flush=True)
        time.sleep(0.2)
except KeyboardInterrupt:
    pass

print(f"\n\n\nSave VA (hex, or Enter to skip): ", end='', flush=True)
ans = input().strip()
if ans:
    va = int(ans, 16)
    which = input("pitch or yaw? (p/y): ").strip().lower()
    fn = '/tmp/fortnite_pitch_va.txt' if which == 'p' else '/tmp/fortnite_yaw_va.txt'
    with open(fn, 'w') as f: f.write(hex(va))
    print(f"Saved {hex(va)} → {fn}")
