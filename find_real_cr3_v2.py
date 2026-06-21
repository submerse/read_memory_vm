#!/usr/bin/env python3
"""
find_real_cr3_v2.py — Find real Fortnite CR3 without EPROCESS walk (no BSOD).

Based on find_real_cr3.py but removes Strategy 1 (EPROCESS scan via list_processes()
which causes EAC to BSOD the VM). Keeps Strategy 2 (vCPU) and Strategy 3 (physical scan).

Key fixes vs original:
  - No list_processes() call — safe to run anytime
  - MODULE_BASE updated to 0x7ffca0c00000 (changed after Fortnite update)
  - Heap probe range extended to cover 0x7fe7..0x7fee AND 0x7ff4..0x7ffc
  - Run from LOBBY (not in active match) for safety

Strategy 2: vCPU CR3 register sampling
Strategy 3: Physical RAM brute-force — every 4KB page checked for valid PML4
            Validation: MZ at exact module base + heap page readable
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

MODULE_BASE = 0x7ffca0c00000   # updated 2026-06-21

print(f"[*] RAM: {vm_mem.RAM_SIZE // (1024**3)} GB")
print(f"[*] Module base: {hex(MODULE_BASE)}\n")

FORTNITE_PML4_IDX = 0xFF
BELOW = vm_mem.BELOW_4G_SIZE

def pa_in_ram(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def pml4_entry_sane(entry):
    if entry is None or not (entry & 1): return False, None
    if entry & (1 << 7): return False, None
    pdpt_pa = entry & 0x000FFFFFFFFFF000
    return pa_in_ram(pdpt_pa), pdpt_pa

def read_pml4(cr3_pa, idx):
    try: return vm_mem._read_u64_pa(cr3_pa + idx * 8)
    except: return None

def test_cr3(cr3_pa, label):
    if not pa_in_ram(cr3_pa): return False
    e_ff = read_pml4(cr3_pa, FORTNITE_PML4_IDX)
    ok, pdpt_pa = pml4_entry_sane(e_ff)
    if not ok: return False

    # Check MZ at exact module base (fast: 1 read)
    mz = vm_mem.read_virt(cr3_pa, MODULE_BASE, 2)
    has_mz = mz == b'MZ'
    if not has_mz: return False   # not Fortnite

    # Count user PML4 density
    density = sum(1 for i in range(256) if (read_pml4(cr3_pa, i) or 0) & 1)

    # Heap probe: check both old and new heap ranges
    # Old range where pitch was found in 20_06: 0x7fe000000000–0x7ff500000000
    # New observed range: 0x7ffc...
    heap_hits = 0
    for va in range(0x7fe700000000, 0x7fee00000000, 0x8000000):   # 128MB stride, old range
        if vm_mem.read_virt(cr3_pa, va, 4) is not None:
            heap_hits += 1
    for va in range(0x7ff000000000, 0x7ff500000000, 0x10000000):  # 256MB stride, mid range
        if vm_mem.read_virt(cr3_pa, va, 4) is not None:
            heap_hits += 1
    for va in range(0x7ffc00000000, 0x7ffd00000000, 0x8000000):   # 128MB stride, new range
        if vm_mem.read_virt(cr3_pa, va, 4) is not None:
            heap_hits += 1

    print(f"  [{label}] {hex(cr3_pa):14s}  density={density:3d}  MZ=OK  heap_hits={heap_hits}")
    return heap_hits > 0

found_cr3 = None

# ── Strategy 2: vCPU sampling ──────────────────────────────────────────────
print("=" * 60)
print("Strategy 2: vCPU CR3 sampling (5s)")
print("=" * 60)
sampled = set()
t0 = time.time()
while time.time() - t0 < 5.0:
    try: sampled.update(vm_mem.get_vcpu_cr3s())
    except: pass
    time.sleep(0.05)
print(f"  Sampled: {[hex(c) for c in sorted(sampled)]}\n")

for cr in sorted(sampled):
    if test_cr3(cr, "vCPU") and not found_cr3:
        found_cr3 = cr
for cr in sorted(sampled):
    c2 = cr + 0x1000
    if pa_in_ram(c2):
        ok, _ = pml4_entry_sane(read_pml4(c2, FORTNITE_PML4_IDX))
        if ok and test_cr3(c2, "vCPU+kpti") and not found_cr3:
            found_cr3 = c2

# ── Strategy 3: Physical RAM brute-force ──────────────────────────────────
print("\n" + "=" * 60)
print("Strategy 3: Physical RAM scan (EAC-safe, no kernel struct access)")
print("=" * 60)

CHUNK = 64 * 1024 * 1024
PAGE  = 0x1000
E_FF  = FORTNITE_PML4_IDX * 8  # 0x7F8

fo = 0; t0 = time.time(); n_cands = 0
all_fortnite = []

while fo < vm_mem.RAM_SIZE:
    size = min(CHUNK, vm_mem.RAM_SIZE - fo)
    try: chunk = vm_mem.read_phys(fo, size)
    except: fo += size; continue

    for page_off in range(0, len(chunk) - PAGE + 1, PAGE):
        if page_off + E_FF + 8 > len(chunk): break
        entry, = struct.unpack_from('<Q', chunk, page_off + E_FF)
        ok, _ = pml4_entry_sane(entry)
        if not ok: continue
        flat = fo + page_off
        gpa = flat if flat < BELOW else flat + 0x80000000
        n_cands += 1
        if test_cr3(gpa, f"scan#{n_cands}"):
            all_fortnite.append(gpa)
            if not found_cr3:
                found_cr3 = gpa

    pct = fo * 100 // vm_mem.RAM_SIZE
    sys.stdout.write(f"\r  {pct}%  {n_cands} PML4 candidates  {len(all_fortnite)} Fortnite hits  {time.time()-t0:.0f}s  ")
    sys.stdout.flush()
    fo += size

print(f"\n  Done: {n_cands} PML4 candidates scanned in {time.time()-t0:.0f}s")

# ── Result ──────────────────────────────────────────────────────────────────
print("\n" + "=" * 60)
if found_cr3:
    print(f"[SUCCESS] CR3 = {hex(found_cr3)}")
    with open('/tmp/fortnite_cr3.txt', 'w') as f: f.write(hex(found_cr3))
    print(f"  Saved to /tmp/fortnite_cr3.txt")
    if all_fortnite:
        print(f"  All Fortnite CR3s found: {[hex(x) for x in all_fortnite]}")
else:
    print("[FAIL] No valid Fortnite CR3 found.")
    print("  If no heap_hits found for any Fortnite CR3, the game heap may have")
    print("  moved outside all probed ranges — tell Claude the output above.")
