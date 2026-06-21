#!/usr/bin/env python3
"""
verify_health_v2.py — Verify CR3 by scanning ALL its mapped VA regions for health.

Unlike the old health_scan.py (fixed range), this:
  1. Reads CR3 from /tmp/fortnite_cr3.txt
  2. Walks the full page table (PML4→PDPT→PD) to find every mapped region
  3. Scans each mapped region for the health f32
  4. User takes damage → checks which addresses changed
"""
import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

PAGE = 0x1000

# Load CR3
try:
    with open('/tmp/fortnite_cr3.txt') as f:
        CR3 = int(f.read().strip(), 16)
    print(f"[*] CR3 = {hex(CR3)}")
except:
    sys.exit("[!] /tmp/fortnite_cr3.txt not found — run find_cr3_v2.py first")

def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def walk_regions(cr3):
    """Walk PML4→PDPT→PD. Return (base, size) for all present user-space regions."""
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
                va = (i4 << 39) | (i3 << 30)
                regions.append((va, 1 << 30))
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

def read_f32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if not d: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

# Walk regions
print("Walking page table…")
regions = walk_regions(CR3)
total_mb = sum(s for _, s in regions) // (1024*1024)
print(f"  {len(regions)} mapped regions  ({total_mb} MB virtual)\n")

for base, size in sorted(regions):
    print(f"  {hex(base):22s} + {size // (1024*1024):5d} MB")
print()

# Ask for health
hp = float(input("Current health: ").strip())
print(f"\nScanning all regions for health={hp} ± 2…")

SCAN_STRIDE = 0x10000   # 64KB between pages — fast first pass
MAX_REGION_MB = 512     # skip single regions larger than 512MB

candidates = {}  # va → f32
for base, size in sorted(regions):
    if size > MAX_REGION_MB * 1024 * 1024:
        print(f"  skip {hex(base)} +{size>>20}MB (too large)")
        continue
    va = base
    while va < base + size:
        raw = vm_mem.read_virt(CR3, va, PAGE)
        if raw:
            for off in range(0, PAGE - 3, 4):
                v, = struct.unpack_from('<f', raw, off)
                if math.isfinite(v) and abs(v - hp) <= 2.0:
                    candidates[va + off] = v
        va += SCAN_STRIDE
    sys.stdout.write(f"\r  {hex(base)}+{size>>20}MB: {len(candidates)} candidates so far  ")
    sys.stdout.flush()

print(f"\n\nFound {len(candidates)} candidates.")

if not candidates:
    print("[FAIL] No health candidates found — wrong CR3 or wrong VA range.")
    sys.exit()

input("\n>>> Take damage now, then press Enter: ")
new_hp = float(input("New health: ").strip())

print(f"\nFiltering for change {hp}→{new_hp}…")
survived = {}
for va, old_v in candidates.items():
    cur = read_f32(va)
    if cur is not None and abs(cur - new_hp) <= 2.0:
        survived[va] = cur

if survived:
    print(f"\n[SUCCESS] {len(survived)} survivors:")
    for va, v in sorted(survived.items()):
        print(f"  {hex(va)}  → {v:.1f}")
    print(f"\nCR3={hex(CR3)} is CORRECT — health confirmed.")
else:
    print(f"\n[FAIL] 0 survivors. CR3={hex(CR3)} is wrong (or health snap too slow).")
