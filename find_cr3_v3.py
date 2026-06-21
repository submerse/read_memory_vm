#!/usr/bin/env python3
"""
find_cr3_v3.py — Bulletproof CR3 finder. Collects ALL Fortnite CR3s,
then ranks by readable game-heap page count to pick the main process.

Improvement over v2:
  - Does NOT stop at first CR3 with MZ — collects all of them
  - For each Fortnite CR3: probes heap VAs (0x7ffc...) for READABLE 4KB pages
  - The correct process (FortniteClient-Win64-Shipping) has many more readable
    heap pages than EAC/launcher helper processes
  - Optional: health value check to confirm winner

Approach A: vCPU CR3 sampling (fast, catches currently-running threads)
Approach B: Full physical RAM scan (exhaustive, catches all page tables in RAM)
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

PAGE  = 0x1000
BELOW = vm_mem.BELOW_4G_SIZE
E_FF  = 0xFF * 8   # PML4[0xFF] byte offset — Fortnite lives in this slot

# Probe these heap VA ranges to count readable pages per CR3.
# These are in the 0x7ffc... region where find_heap_range found large mappings.
# We sample up to PROBE_PAGES pages from each range.
HEAP_PROBE_RANGES = [
    (0x7ffc00000000, 0x7ffd00000000),   # broad 0x7ffc heap range
    (0x7ff400000000, 0x7ff600000000),   # old heap range (previous sessions)
]
PROBE_STRIDE = 0x10000    # probe every 64KB — fast survey
PROBE_PAGES  = 256        # max pages to probe per range per CR3

# ── Helpers ───────────────────────────────────────────────────────────────────
def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def pml4_ok(e):
    if e is None or not (e & 1) or (e & (1 << 7)): return False, None
    p = e & 0x000FFFFFFFFFF000
    return pa_ok(p), p

def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def find_mz_and_base(cr3):
    """Scan 0x7ff000000000–0x7fff00000000 in 4MB strides for MZ. Returns (va, bytes) or (None,None)."""
    for va in range(0x7ff000000000, 0x7fff00000000, 4 * 1024 * 1024):
        d = vm_mem.read_virt(cr3, va, 4)
        if d and d[:2] == b'MZ':
            return va, d
    return None, None

def count_readable_heap_pages(cr3):
    """Count how many heap pages are actually readable at 4KB level."""
    readable = 0
    for lo, hi in HEAP_PROBE_RANGES:
        n = 0
        va = lo
        while va < hi and n < PROBE_PAGES:
            d = vm_mem.read_virt(cr3, va, 4)
            if d is not None:
                readable += 1
            n += 1
            va += PROBE_STRIDE
    return readable

def density(cr3):
    return sum(1 for i in range(256) if (read64(cr3 + i * 8) or 0) & 1)

def validate_cr3(cr3, label):
    """Returns dict with findings, or None if not a valid PML4."""
    if not pa_ok(cr3): return None
    e_ff = read64(cr3 + E_FF)
    ok, _ = pml4_ok(e_ff)
    if not ok: return None
    d = density(cr3)
    if d < 2: return None
    mz_va, _ = find_mz_and_base(cr3)
    if not mz_va: return None
    heap_pages = count_readable_heap_pages(cr3)
    print(f"  [{label}] {hex(cr3):14s}  density={d:3d}  MZ={hex(mz_va)}  heap_readable={heap_pages}")
    return {'cr3': cr3, 'mz_va': mz_va, 'density': d, 'heap_pages': heap_pages}

# ── Approach A: vCPU sampling ─────────────────────────────────────────────────
print("=" * 65)
print("Approach A — vCPU CR3 sampling (10s, move mouse in-game)")
print("=" * 65)
sampled = set()
t0 = time.time()
while time.time() - t0 < 10.0:
    try: sampled.update(vm_mem.get_vcpu_cr3s())
    except: pass
    time.sleep(0.05)
print(f"  Sampled: {[hex(c) for c in sorted(sampled)]}\n")

all_results = {}
for cr3 in sorted(sampled):
    r = validate_cr3(cr3, "vCPU")
    if r: all_results[cr3] = r
    r2 = validate_cr3(cr3 + 0x1000, "vCPU+kpti")
    if r2: all_results[cr3 + 0x1000] = r2

# ── Approach B: full physical RAM scan ───────────────────────────────────────
print()
print("=" * 65)
print("Approach B — Full physical RAM scan (finds all page tables)")
print("=" * 65)
CHUNK = 64 * 1024 * 1024
fo = 0
t0 = time.time()
n_cands = 0
while fo < vm_mem.RAM_SIZE:
    size = min(CHUNK, vm_mem.RAM_SIZE - fo)
    try: chunk = vm_mem.read_phys(fo, size)
    except: fo += size; continue
    for off in range(0, len(chunk) - PAGE + 1, PAGE):
        if off + E_FF + 8 > len(chunk): break
        e, = struct.unpack_from('<Q', chunk, off + E_FF)
        ok, _ = pml4_ok(e)
        if not ok: continue
        flat = fo + off
        gpa = flat if flat < BELOW else flat + 0x80000000
        if gpa in all_results: continue   # already validated
        n_cands += 1
        r = validate_cr3(gpa, f"scan#{n_cands}")
        if r: all_results[gpa] = r
    pct = fo * 100 // vm_mem.RAM_SIZE
    sys.stdout.write(f"\r  {pct}%  {n_cands} PML4 candidates  {len(all_results)} Fortnite CR3s  {time.time()-t0:.0f}s  ")
    sys.stdout.flush()
    fo += size
print(f"\r  Done — {n_cands} candidates  {len(all_results)} Fortnite CR3s  {time.time()-t0:.0f}s       \n")

# ── Pick best CR3 ─────────────────────────────────────────────────────────────
print("=" * 65)
if not all_results:
    print("[FAIL] No Fortnite CR3 found.")
    sys.exit()

# Rank by readable heap pages (primary), then density (secondary)
ranked = sorted(all_results.values(), key=lambda r: (r['heap_pages'], r['density']), reverse=True)

print(f"[*] {len(ranked)} Fortnite CR3(s) found, ranked by readable heap pages:\n")
for i, r in enumerate(ranked):
    tag = " ← BEST" if i == 0 else ""
    print(f"  #{i+1}  CR3={hex(r['cr3']):14s}  heap_readable={r['heap_pages']:4d}  density={r['density']:3d}{tag}")

best = ranked[0]
print()

# Optional health check
hp_str = input("Enter your current health to verify (or Enter to skip): ").strip()
if hp_str:
    import math
    hp = float(hp_str)
    print(f"Checking which CR3 can see health={hp}…")
    for r in ranked:
        cr3 = r['cr3']
        # Quick scan of readable heap pages for health value
        found_hp = False
        for lo, hi in HEAP_PROBE_RANGES:
            va = lo
            while va < hi:
                raw = vm_mem.read_virt(cr3, va, PAGE)
                if raw:
                    for off in range(0, PAGE - 3, 4):
                        v, = struct.unpack_from('<f', raw, off)
                        if math.isfinite(v) and abs(v - hp) < 1.5:
                            found_hp = True
                            break
                if found_hp: break
                va += PROBE_STRIDE
            if found_hp: break
        tag = " ← HEALTH FOUND" if found_hp else ""
        print(f"  CR3={hex(cr3):14s}  health={hp}  {'FOUND' if found_hp else 'not found'}{tag}")
        if found_hp:
            best = r
            break

cr3 = best['cr3']
with open('/tmp/fortnite_cr3.txt', 'w') as f: f.write(hex(cr3))
print(f"\n[SUCCESS] CR3 = {hex(cr3)}  (saved to /tmp/fortnite_cr3.txt)")
print(f"  module base = {hex(best['mz_va'])}")
print(f"  Run change_scan.py to find pitch.")
