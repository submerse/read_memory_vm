#!/usr/bin/env python3
"""
scan_v4.py — Page-level CRC narrowing first, per-value only at the end.

Problem with v3: 58M f32 candidates → per-value comparison hangs.
Fix: stay at PAGE level (CRC hashes) for all STILL/MOVE rounds.
     Only extract individual f32 once candidate pages <= 50.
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

def crc_subset(page_list, label=""):
    h = {}
    for va in page_list:
        r = vm_mem.read_virt(CR3, va, PAGE)
        if r: h[va] = zlib.crc32(r)
    if label:
        print(f"  hashed {len(h):,} candidate pages")
    return h

# ── Phase 1 + 2: baseline → move → find dirty candidate pages ─────────────────
print("=" * 55)
print("  INITIAL SCAN — hold completely still")
print("=" * 55)
crc1 = crc_all(ALL_PAGES, "baseline")

print()
print("=" * 55)
input("  MOVE camera (spin left/right). Press Enter when done… ")
crc2 = crc_all(ALL_PAGES, "after-move")

cand_pages = [va for va in crc2 if va in crc1 and crc1[va] != crc2[va]]
print(f"  {len(cand_pages):,} dirty pages — these are our candidates\n")
del crc1, crc2

if not cand_pages:
    sys.exit("[!] 0 dirty pages — was Fortnite focused?")

prev_crc = crc_subset(cand_pages)
rnd = 0

# ── Rounds: page-level CRC narrowing ─────────────────────────────────────────
while len(cand_pages) > 50:
    rnd += 1
    if rnd % 2 == 1:
        action = "HOLD STILL"
        want_change = False
    else:
        action = "MOVE camera (spin left/right)"
        want_change = True

    print(f"Round {rnd} — {action}  [{len(cand_pages):,} pages]")
    input(f"  {action}, then press Enter… ")

    cur_crc = crc_subset(cand_pages)

    if want_change:
        kept = [va for va in cand_pages if va in prev_crc and va in cur_crc
                and cur_crc[va] != prev_crc[va]]
    else:
        kept = [va for va in cand_pages if va in prev_crc and va in cur_crc
                and cur_crc[va] == prev_crc[va]]

    label = "changed" if want_change else "unchanged"
    print(f"  {len(cand_pages):,} → {len(kept):,} pages {label}\n")

    prev_crc = cur_crc
    if kept:
        cand_pages = kept
    else:
        print("  [!] 0 survivors — redo this round without saving")

print(f"\n  Narrowed to {len(cand_pages)} candidate pages — switching to per-value mode")

# ── Extract f32 from remaining candidate pages ────────────────────────────────
def extract_f32_from_pages(page_list):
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

cands = extract_f32_from_pages(cand_pages)
print(f"  {len(cands):,} f32 in [{VMIN},{VMAX}] from candidate pages")

prev = dict(cands)
rnd2 = 0

while len(cands) > 8:
    rnd2 += 1
    if rnd2 % 2 == 1:
        action = "HOLD STILL"
        want_change = False
    else:
        action = "MOVE camera (spin left/right)"
        want_change = True

    print(f"\nValue round {rnd2} — {action}  [{len(cands):,} values]")
    input(f"  {action}, then press Enter… ")

    cur = read_cands(cands)

    if want_change:
        kept = {a: v for a, v in cur.items() if a in prev and v != prev[a]}
    else:
        kept = {a: v for a, v in cur.items() if a in prev and v == prev[a]}

    label = "changed" if want_change else "unchanged"
    print(f"  {len(cands):,} → {len(kept):,} {label}")

    prev = cur
    if kept:
        cands = kept
    else:
        print("  [!] 0 survivors — redo this round")
        cands = cur or cands

# ── Results ───────────────────────────────────────────────────────────────────
print("\n" + "=" * 55)
for va in sorted(cands):
    print(f"  {hex(va):22s}  {cands[va]:+9.3f}°")
print(f"  Total: {len(cands)}")
print("=" * 55)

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
