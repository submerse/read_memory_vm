#!/usr/bin/env python3
"""
find_cr3_simple.py — Find Fortnite CR3 via physical scan + exact MZ check.

Approach:
  1. Scan every 4KB physical page for a valid PML4[0xFF] entry
  2. For each candidate: check MZ at EXACT Fortnite module base (1 read)
  3. Collect all Fortnite-matched CR3s, rank by readable page count
  4. The main process has the most readable pages

Run from lobby. ~3-5 min for 16GB.
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

PAGE  = 0x1000
BELOW = vm_mem.BELOW_4G_SIZE
E_FF  = 0xFF * 8

MZ_BASES = [0x7ffca0c00000, 0x7ffca6c00000]

def read64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def pml4_entry_ok(e):
    """Check a PML4 entry looks like a real page table pointer."""
    if not e or not (e & 1): return False
    if e & (1 << 7): return False           # PS bit invalid in PML4
    return pa_ok(e & 0x000FFFFFFFFFF000)

def has_mz(cr3):
    for base in MZ_BASES:
        d = vm_mem.read_virt(cr3, base, 2)
        if d == b'MZ':
            return base
    return None

def density(cr3):
    return sum(1 for i in range(256) if pml4_entry_ok(read64(cr3 + i * 8) or 0))

def count_readable(cr3):
    """Walk PML4→PDPT→PD and count readable 4KB pages (sampled)."""
    readable = 0
    pml4 = cr3 & 0x000FFFFFFFFFF000
    for i4 in range(256):
        e4 = read64(pml4 + i4 * 8)
        if not pml4_entry_ok(e4): continue
        pdpt = e4 & 0x000FFFFFFFFFF000
        if not pa_ok(pdpt): continue
        for i3 in range(512):
            e3 = read64(pdpt + i3 * 8)
            if not e3 or not (e3 & 1): continue
            if e3 & (1 << 7):   # 1GB page
                va = (i4 << 39) | (i3 << 30)
                if vm_mem.read_virt(cr3, va, 4): readable += 1
                continue
            pd = e3 & 0x000FFFFFFFFFF000
            if not pa_ok(pd): continue
            for i2 in range(0, 512, 8):   # sample every 8th 2MB slot
                e2 = read64(pd + i2 * 8)
                if not e2 or not (e2 & 1): continue
                va = (i4 << 39) | (i3 << 30) | (i2 << 21)
                if vm_mem.read_virt(cr3, va, 4): readable += 1
    return readable

print(f"[*] RAM: {vm_mem.RAM_SIZE // (1024**3)} GB")
print("Phase 1: scanning physical RAM for PML4[0xFF] candidates…\n")

CHUNK = 64 * 1024 * 1024
pml4_cands = []
fo = 0; t0 = time.time()

while fo < vm_mem.RAM_SIZE:
    size = min(CHUNK, vm_mem.RAM_SIZE - fo)
    try: chunk = vm_mem.read_phys(fo, size)
    except: fo += size; continue
    for off in range(0, len(chunk) - PAGE + 1, PAGE):
        if off + E_FF + 8 > len(chunk): break
        e, = struct.unpack_from('<Q', chunk, off + E_FF)
        if not pml4_entry_ok(e): continue
        flat = fo + off
        gpa  = flat if flat < BELOW else flat + 0x80000000
        pml4_cands.append(gpa)
    pct = fo * 100 // vm_mem.RAM_SIZE
    sys.stdout.write(f"\r  {pct}%  {len(pml4_cands)} candidates  {time.time()-t0:.0f}s  ")
    sys.stdout.flush()
    fo += size

print(f"\n  Done: {len(pml4_cands)} candidates\n")

print("Phase 2: checking MZ at exact Fortnite module base for each candidate…")
fortnite_cr3s = []
for i, cr3 in enumerate(pml4_cands):
    mz = has_mz(cr3)
    if mz:
        fortnite_cr3s.append((cr3, mz))
        print(f"  [{i}/{len(pml4_cands)}] CR3={hex(cr3)}  MZ@{hex(mz)}")
    if i % 500 == 0:
        sys.stdout.write(f"\r  checked {i}/{len(pml4_cands)}  found {len(fortnite_cr3s)} Fortnite CR3s  ")
        sys.stdout.flush()

print(f"\n  Found {len(fortnite_cr3s)} Fortnite CR3s\n")

if not fortnite_cr3s:
    print("[FAIL] No Fortnite CR3 found. Module base may have changed.")
    print("  Known MZ bases tried:", [hex(b) for b in MZ_BASES])
    print("  Run find_cr3_v2.py from lobby — it will show the actual MZ base found.")
    sys.exit()

print("Phase 3: counting readable pages for each Fortnite CR3…")
results = []
for cr3, mz in fortnite_cr3s:
    d = density(cr3)
    r = count_readable(cr3)
    print(f"  CR3={hex(cr3):14s}  MZ@{hex(mz)}  density={d}  readable_samples={r}")
    results.append((cr3, d, r, mz))

results.sort(key=lambda x: (-x[2], -x[1]))

print(f"\nRanked (main process has most readable pages):\n")
for cr3, d, r, mz in results:
    tag = " ← BEST" if cr3 == results[0][0] else ""
    print(f"  CR3={hex(cr3):14s}  density={d:3d}  readable={r:4d}  MZ@{hex(mz)}{tag}")

best = results[0][0]
with open('/tmp/fortnite_cr3.txt', 'w') as f: f.write(hex(best))
print(f"\n[SAVED] CR3 = {hex(best)}")
print("Next: sudo python3 verify_health_v2.py")
