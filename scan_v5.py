#!/usr/bin/env python3
"""
scan_v5.py — CE-style + pitch-elimination filter.

Cycle: page-level CRC narrowing (MOVE/STILL) to get candidate pages,
then per-value with an extra LOOK UP/DOWN phase to kill pitch-sensitive values.
World yaw must NOT change when looking up/down — everything else does.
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

# ── CRC helpers ───────────────────────────────────────────────────────────────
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
    h = {}
    for va in page_list:
        r = vm_mem.read_virt(CR3, va, PAGE)
        if r: h[va] = zlib.crc32(r)
    return h

# ── f32 extract / re-read ─────────────────────────────────────────────────────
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

# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 1 — Page-level CRC narrowing with YAW movements (spin L/R)
# ═══════════════════════════════════════════════════════════════════════════════
print("=" * 60)
print("  INITIAL SCAN — hold completely still")
print("=" * 60)
crc1 = crc_all(ALL_PAGES, "baseline")

print()
print("=" * 60)
input("  SPIN left/right. Press Enter when done… ")
crc2 = crc_all(ALL_PAGES, "after-spin")

cand_pages = [va for va in crc2 if va in crc1 and crc1[va] != crc2[va]]
print(f"  {len(cand_pages):,} dirty pages\n")
del crc1, crc2

if not cand_pages:
    sys.exit("[!] 0 dirty pages")

prev_crc = crc_subset(cand_pages)
rnd = 0

# Page-level STILL/MOVE cycles (fast — no per-value work)
while len(cand_pages) > 30:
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

print(f"  → {len(cand_pages)} candidate pages. Extracting f32 values…")
cands = extract_f32(cand_pages)
print(f"  {len(cands):,} f32 in [{VMIN},{VMAX}]")

# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 2 — Per-value YAW cycles (spin L/R)
# ═══════════════════════════════════════════════════════════════════════════════
prev = dict(cands)
stuck = 0

while len(cands) > 8:
    # After 3 stuck rounds, break into pitch-elimination
    if stuck >= 3:
        break

    rnd += 1
    want_change = (rnd % 2 == 0)
    action = "SPIN left/right" if want_change else "HOLD STILL"

    print(f"\nValue round {rnd} — {action}  [{len(cands):,} values]")
    input(f"  {action}, then press Enter… ")

    cur = read_cands(cands)
    if want_change:
        kept = {a: v for a, v in cur.items() if a in prev and v != prev[a]}
    else:
        kept = {a: v for a, v in cur.items() if a in prev and v == prev[a]}

    before = len(cands)
    print(f"  {before:,} → {len(kept):,}")

    prev = cur
    if kept:
        if len(kept) == before:
            stuck += 1
        else:
            stuck = 0
        cands = kept
    else:
        print("  [!] 0 survivors — redo")
        stuck += 1

# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 3 — Pitch elimination: look UP/DOWN, kill anything that changes
# World yaw MUST NOT change during pitch-only movement
# ═══════════════════════════════════════════════════════════════════════════════
print(f"\n{'=' * 60}")
print(f"  PITCH ELIMINATION — {len(cands)} values remain")
print(f"  World yaw does NOT change when looking up/down.")
print(f"{'=' * 60}")

for attempt in range(4):
    snap_before = read_cands(cands)
    print(f"\nPitch filter {attempt+1}:")
    input("  LOOK UP AND DOWN only (no turning left/right). Press Enter… ")
    snap_after = read_cands(cands)

    # Remove anything that changed more than 5° (allows slight hand drift)
    kept = {a: v for a, v in snap_after.items()
            if a in snap_before and abs(v - snap_before[a]) < 5.0}
    print(f"  {len(cands):,} → {len(kept):,} (removed {len(cands)-len(kept)} pitch-sensitive)")

    if kept:
        cands = kept
    if len(cands) <= 8:
        break

# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 4 — Confirm: spin L/R → survivors must change
# ═══════════════════════════════════════════════════════════════════════════════
if len(cands) > 0:
    print(f"\n{'=' * 60}")
    print(f"  YAW CONFIRM — {len(cands)} remain after pitch filter")
    print(f"{'=' * 60}")
    snap_before = read_cands(cands)
    input("  Now SPIN LEFT/RIGHT. Press Enter… ")
    snap_after = read_cands(cands)

    confirmed = {a: v for a, v in snap_after.items()
                 if a in snap_before and v != snap_before[a]}
    print(f"  {len(cands):,} → {len(confirmed):,} confirmed yaw candidates")
    if confirmed:
        cands = confirmed

# ── Results ───────────────────────────────────────────────────────────────────
print("\n" + "=" * 60)
for va in sorted(cands):
    print(f"  {hex(va):22s}  {cands[va]:+9.3f}°")
print(f"  Total: {len(cands)}")
print("=" * 60)

# ── Live watch ────────────────────────────────────────────────────────────────
fmt = lambda v: f"{v:+9.3f}" if v is not None else "      N/A"

def rv(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if not d: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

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
