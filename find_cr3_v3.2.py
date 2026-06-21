#!/usr/bin/env python3
"""
find_cr3_v3.2 — Fast, targeted CR3 finder + heap locator.

Key fix over v3/v3.1:
  - MZ check uses EXACT module base (0x7ffca0c00000) not a stride scan.
    The stride scan matched ANY process with a DLL in 0x7ff... range (every Windows process).
  - For each real Fortnite CR3: walks full page table (PML4→PDPT→PD, fast 2MB granularity)
    to find ALL mapped VA regions and which are actually readable.
  - This tells us WHERE the game heap lives without assuming 0x7ffc...
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

MODULE_BASE = 0x7ffca0c00000
PAGE  = 0x1000
BELOW = vm_mem.BELOW_4G_SIZE

def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def is_fortnite_cr3(cr3):
    """Check MZ at exact module base. Fast: 1 read."""
    mz = vm_mem.read_virt(cr3, MODULE_BASE, 2)
    return mz == b'MZ'

def walk_regions(cr3):
    """Walk PML4→PDPT→PD, return all present VA regions (2MB granularity)."""
    regions = []
    pml4_pa = cr3 & 0x000FFFFFFFFFF000
    for i4 in range(256):
        e4 = read64(pml4_pa + i4 * 8)
        if not e4 or not (e4 & 1): continue
        pdpt_pa = e4 & 0x000FFFFFFFFFF000
        if not pa_ok(pdpt_pa): continue
        for i3 in range(512):
            e3 = read64(pdpt_pa + i3 * 8)
            if not e3 or not (e3 & 1): continue
            if e3 & (1 << 7):
                va = (i4 << 39) | (i3 << 30)
                regions.append((va, 1 << 30))
                continue
            pd_pa = e3 & 0x000FFFFFFFFFF000
            if not pa_ok(pd_pa): continue
            run_start = None; count = 0
            for i2 in range(512):
                e2 = read64(pd_pa + i2 * 8)
                present = bool(e2 and (e2 & 1))
                if present:
                    if run_start is None:
                        run_start = (i4 << 39) | (i3 << 30) | (i2 << 21)
                    count += 1
                else:
                    if run_start:
                        regions.append((run_start, count << 21))
                        run_start = None; count = 0
            if run_start:
                regions.append((run_start, count << 21))
    return regions

def probe_region(cr3, base, size, max_probes=64):
    """Sample up to max_probes pages from a region. Returns readable count."""
    readable = 0
    stride = max(PAGE, size // max_probes)
    va = base
    n = 0
    while va < base + size and n < max_probes:
        if vm_mem.read_virt(cr3, va, 4) is not None:
            readable += 1
        va += stride
        n += 1
    return readable

# ── Step 1: collect all Fortnite CR3s (vCPU + quick physical scan) ────────────
print(f"Looking for CR3s with MZ at exactly {hex(MODULE_BASE)}\n")

fortnite_cr3s = {}

# vCPU sample
print("A) vCPU sampling (10s)…")
sampled = set()
t0 = time.time()
while time.time() - t0 < 10.0:
    try: sampled.update(vm_mem.get_vcpu_cr3s())
    except: pass
    time.sleep(0.05)
for cr3 in sorted(sampled):
    for c in [cr3, cr3 + 0x1000]:
        if is_fortnite_cr3(c):
            print(f"  vCPU: {hex(c)} ✓")
            fortnite_cr3s[c] = {}

# Physical scan — only keep candidates with present PML4[0xFF] AND readable MZ
print(f"\nB) Physical RAM scan (looking for MZ={hex(MODULE_BASE)} only)…")
CHUNK = 64 * 1024 * 1024
E_FF  = 0xFF * 8
fo = 0; n = 0; found = 0
t0 = time.time()
while fo < vm_mem.RAM_SIZE:
    size = min(CHUNK, vm_mem.RAM_SIZE - fo)
    try: chunk = vm_mem.read_phys(fo, size)
    except: fo += size; continue
    for off in range(0, len(chunk) - PAGE + 1, PAGE):
        if off + E_FF + 8 > len(chunk): break
        e, = struct.unpack_from('<Q', chunk, off + E_FF)
        if not (e & 1) or (e & (1 << 7)): continue
        pdpt = e & 0x000FFFFFFFFFF000
        if not pa_ok(pdpt): continue
        flat = fo + off
        gpa = flat if flat < BELOW else flat + 0x80000000
        if gpa in fortnite_cr3s: continue
        n += 1
        if is_fortnite_cr3(gpa):
            found += 1
            fortnite_cr3s[gpa] = {}
            sys.stdout.write(f"\n  found #{found}: CR3={hex(gpa)}")
    pct = fo * 100 // vm_mem.RAM_SIZE
    sys.stdout.write(f"\r  {pct}%  {n} candidates  {found} Fortnite CR3s  {time.time()-t0:.0f}s  ")
    sys.stdout.flush()
    fo += size
print(f"\n  Done: {found} Fortnite CR3s total\n")

if not fortnite_cr3s:
    print("[FAIL] No CR3 with MZ at module base found.")
    sys.exit()

# ── Step 2: walk page tables and find readable regions ────────────────────────
print("=" * 65)
print("Walking page tables for each Fortnite CR3…\n")

for cr3 in sorted(fortnite_cr3s):
    print(f"CR3 = {hex(cr3)}")
    regions = walk_regions(cr3)
    total_mb = sum(s for _, s in regions) // (1024*1024)
    print(f"  {len(regions)} mapped regions  ({total_mb} MB virtual)")

    readable_regions = []
    for base, size in sorted(regions):
        r = probe_region(cr3, base, size)
        mb = size // (1024*1024)
        if r > 0:
            print(f"  → {hex(base):22s} +{mb:6d}MB  readable_samples={r}")
            readable_regions.append((base, size, r))
        # else: skip unreadable

    fortnite_cr3s[cr3] = readable_regions
    total_readable = sum(r for _, _, r in readable_regions)
    print(f"  TOTAL readable samples: {total_readable}\n")

# ── Step 3: pick best and health-check ────────────────────────────────────────
ranked = sorted(fortnite_cr3s.items(),
                key=lambda x: sum(r for _, _, r in x[1]), reverse=True)

print("=" * 65)
print("Ranking by total readable pages:\n")
for cr3, rr in ranked:
    total = sum(r for _, _, r in rr)
    print(f"  CR3={hex(cr3):14s}  total_readable={total}")

best_cr3 = ranked[0][0]

hp_str = input("\nCurrent health to verify best CR3 (Enter to skip): ").strip()
if hp_str:
    target = float(hp_str)
    print(f"Scanning readable regions of CR3={hex(best_cr3)} for health={target}…")
    found_hp = False
    for base, size, _ in fortnite_cr3s[best_cr3]:
        stride = max(PAGE, size // 256)
        va = base
        while va < base + size:
            raw = vm_mem.read_virt(best_cr3, va, PAGE)
            if raw:
                for off in range(0, PAGE-3, 4):
                    v, = struct.unpack_from('<f', raw, off)
                    if math.isfinite(v) and abs(v - target) < 1.5:
                        print(f"  [FOUND] health≈{v:.1f} at VA={hex(va+off)}")
                        found_hp = True
            va += stride
    if not found_hp:
        print(f"  health={target} not found in readable regions.")

with open('/tmp/fortnite_cr3.txt', 'w') as f: f.write(hex(best_cr3))
print(f"\n[SAVED] CR3 = {hex(best_cr3)}")
