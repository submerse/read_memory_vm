#!/usr/bin/env python3
"""
find_correct_cr3.py — Find the correct FortniteClient CR3 via health tracking.

Problem: we've only been reading DLL code pages (0x7ff4..–0x7ffd..). The actual
game heap (health, camera) is in a different VA region that varies per CR3.

Approach:
  1. Sample all vCPU CR3s
  2. For each CR3: walk the full page table (PML4→PDPT→PD) to find ALL mapped
     regions (fast, 2MB granularity, no 4KB page reads needed)
  3. Scan readable 4KB pages within found regions for health value
  4. User takes damage → find which CR3 tracked the change
  5. Save the winning CR3
"""
import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()
print(f"RAM = {vm_mem.RAM_SIZE // (1024**3)} GB\n")

PAGE = 0x1000

# ── Page table helpers ────────────────────────────────────────────────────────
def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def find_mapped_regions(cr3):
    """Walk PML4→PDPT→PD and collect all present 2MB or 1GB regions (user space only)."""
    regions = []
    pml4_pa = cr3 & 0x000FFFFFFFFFF000
    for i4 in range(256):   # user space only
        e4 = read64(pml4_pa + i4 * 8)
        if not e4 or not (e4 & 1): continue
        pdpt_pa = e4 & 0x000FFFFFFFFFF000
        if not pa_ok(pdpt_pa): continue
        for i3 in range(512):
            e3 = read64(pdpt_pa + i3 * 8)
            if not e3 or not (e3 & 1): continue
            if e3 & (1 << 7):   # 1GB huge
                va = (i4 << 39) | (i3 << 30)
                regions.append((va, 1 << 30))
                continue
            pd_pa = e3 & 0x000FFFFFFFFFF000
            if not pa_ok(pd_pa): continue
            run_start = None; run_count = 0
            for i2 in range(512):
                e2 = read64(pd_pa + i2 * 8)
                present = bool(e2 and (e2 & 1))
                va = (i4 << 39) | (i3 << 30) | (i2 << 21)
                if present:
                    if run_start is None: run_start = va
                    run_count += 1
                else:
                    if run_start:
                        regions.append((run_start, run_count << 21))
                        run_start = None; run_count = 0
            if run_start:
                regions.append((run_start, run_count << 21))
    return regions

def scan_region_for_value(cr3, base, size, target, tol=2.0, max_pages=65536):
    """Read 4KB pages within a region and find f32 near target.
    Stops after max_pages attempts (default 256MB of VA space)."""
    hits = {}
    attempts = 0
    va = base
    while va < base + size and attempts < max_pages:
        raw = vm_mem.read_virt(cr3, va, PAGE)
        if raw:
            for off in range(0, PAGE - 3, 4):
                v, = struct.unpack_from('<f', raw, off)
                if math.isfinite(v) and abs(v - target) <= tol:
                    hits[va + off] = v
        attempts += 1
        va += PAGE
    return hits

def read_f32(cr3, va):
    d = vm_mem.read_virt(cr3, va, 4)
    if not d: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

# ── Step 1: sample CR3s ───────────────────────────────────────────────────────
print("Step 1 — sampling vCPU CR3s for 10s (be in-game)")
sampled = set()
t0 = time.time()
while time.time() - t0 < 10.0:
    try: sampled.update(vm_mem.get_vcpu_cr3s())
    except: pass
    time.sleep(0.1)

all_cr3s = sorted(sampled)
print(f"  Sampled {len(all_cr3s)} CR3s: {[hex(c) for c in all_cr3s]}\n")

# ── Step 2: walk page tables for all CR3s ─────────────────────────────────────
print("Step 2 — walking page tables for each CR3…")
cr3_regions = {}
for cr3 in all_cr3s:
    regions = find_mapped_regions(cr3)
    total_mb = sum(s for _, s in regions) // (1024 * 1024)
    cr3_regions[cr3] = regions
    print(f"  CR3={hex(cr3):14s}  {len(regions):3d} regions  {total_mb:6d} MB total")
print()

# ── Step 3: scan for health value ─────────────────────────────────────────────
hp_str = input("Current health: ").strip()
hp = float(hp_str)

print(f"\nScanning all CR3s for health={hp}… (skipping regions >2GB, max 256MB VA per region)\n")
cr3_hits = {}
for cr3, regions in cr3_regions.items():
    hits = {}
    for base, size in regions:
        if size > 2 * 1024 * 1024 * 1024: continue
        sys.stdout.write(f"\r  CR3={hex(cr3):14s}  scanning {hex(base)} +{size//1024//1024}MB…    ")
        sys.stdout.flush()
        h = scan_region_for_value(cr3, base, size, hp)
        hits.update(h)
    cr3_hits[cr3] = hits
    print(f"\r  CR3={hex(cr3):14s}  {len(hits):6,} candidates          ", flush=True)

print()
print("→ Take damage now, then enter new health:")
new_hp = float(input("New health: ").strip())

# ── Step 4: find winner ───────────────────────────────────────────────────────
print(f"\nChecking which CR3 tracked {hp}→{new_hp}…\n")
winners = {}
for cr3, hits in cr3_hits.items():
    if not hits: continue
    survived = {}
    for va, old_v in hits.items():
        cur = read_f32(cr3, va)
        if cur is not None and abs(cur - new_hp) <= 2.0:
            survived[va] = cur
    if survived:
        print(f"  [WIN] CR3={hex(cr3)}  health VAs: {[hex(v) for v in list(survived)[:5]]}")
        winners[cr3] = survived
    else:
        print(f"  [--]  CR3={hex(cr3)}  {len(hits)} candidates, none matched {new_hp}")

print()
if not winners:
    print("[FAIL] No CR3 tracked health.")
    print("  Options:")
    print("  1. Health may be stored as int32, not f32 — try int scan")
    print("  2. Run phys_pitch_scan.py to scan raw physical RAM (bypasses all CR3 issues)")
elif len(winners) == 1:
    cr3 = next(iter(winners))
    print(f"[SUCCESS] Correct CR3 = {hex(cr3)}")
    with open('/tmp/fortnite_cr3.txt', 'w') as f: f.write(hex(cr3))
    print("  Saved → now run change_scan.py for pitch")
else:
    print(f"Multiple winners: {[hex(c) for c in winners]}. Take more damage to narrow down.")
