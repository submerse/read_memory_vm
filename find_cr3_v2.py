#!/usr/bin/env python3
"""
find_cr3_v2.py — Two-pronged CR3 search.

Approach A: vCPU CR3 register sampling (KVM_GET_SREGS, no Windows memory touched).
Approach B: Full physical RAM scan from flat offset 0 (no cutoff).
            The BSOD was caused by list_processes() EPROCESS walk — NOT by raw
            sequential pread of physical memory. This scan does no EPROCESS access.

Validation: for each candidate, scan VAs 0x7ff000000000–0x7fff00000000 in 4MB
strides looking for MZ bytes, to handle a changed module base.
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

PAGE  = 0x1000
BELOW = vm_mem.BELOW_4G_SIZE   # 0x80000000
E_FF  = 0xFF * 8
GWORLD_RVA = 0x16c79c18

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def pml4_ok(e):
    if e is None or not (e & 1) or (e & (1<<7)): return False, None
    p = e & 0x000FFFFFFFFFF000
    return pa_ok(p), p

def read_pa64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def find_mz(cr3_pa):
    """Scan 0x7ff000000000–0x7fff00000000 in 4MB strides for MZ header."""
    for va in range(0x7ff000000000, 0x7fff00000000, 4 * 1024 * 1024):
        try:
            d = vm_mem.read_virt(cr3_pa, va, 4)
        except:
            continue
        if d and d[:2] == b'MZ':
            return va, d
    return None, None

def test_cr3(cr3_pa, label):
    if not pa_ok(cr3_pa): return False, None
    e_ff = read_pa64(cr3_pa + E_FF)
    ok, pdpt = pml4_ok(e_ff)
    if not ok: return False, None
    density = sum(1 for i in range(256) if (read_pa64(cr3_pa + i*8) or 0) & 1)
    if density < 2: return False, None
    mz_va, mz_bytes = find_mz(cr3_pa)
    if mz_va:
        print(f"  [{label}] {hex(cr3_pa)}: density={density}  MZ at {hex(mz_va)} → FORTNITE")
        return True, mz_va
    else:
        # Print anyway so user can see what we find
        print(f"  [{label}] {hex(cr3_pa)}: density={density}  no MZ in 0x7ff0..0x7fff range")
        return False, None

found_cr3  = None
module_base = None

# ── Approach A: vCPU CR3 sampling ────────────────────────────────────────────
print("═"*60)
print("Approach A: vCPU CR3 register sampling (10 seconds)")
print("  Move the mouse in-game while this runs to increase")
print("  the chance Fortnite is scheduled on a vCPU we catch.")
print("═"*60)
sampled = set()
t0 = time.time()
while time.time() - t0 < 10.0:
    try:
        crs = vm_mem.get_vcpu_cr3s()
        sampled.update(crs)
    except: pass
    time.sleep(0.05)
print(f"  Sampled {len(sampled)} unique CR3 values: {[hex(c) for c in sorted(sampled)]}")
for cr in sorted(sampled):
    ok, base = test_cr3(cr, "vCPU")
    if ok and not found_cr3:
        found_cr3, module_base = cr, base
# also try +0x1000 (KPTI shadow page table)
for cr in sorted(sampled):
    c2 = cr + 0x1000
    ok, base = test_cr3(c2, "vCPU+0x1000")
    if ok and not found_cr3:
        found_cr3, module_base = c2, base

# ── Approach B: full physical RAM scan ───────────────────────────────────────
if not found_cr3:
    print()
    print("═"*60)
    print("Approach B: Full physical RAM scan (no cutoff, EAC-safe reads)")
    print(f"  RAM: {vm_mem.RAM_SIZE//1024//1024//1024}GB")
    print("═"*60)
    CHUNK = 64 * 1024 * 1024
    fo = 0
    t0 = time.time()
    n_cands = 0
    while fo < vm_mem.RAM_SIZE and not found_cr3:
        size = min(CHUNK, vm_mem.RAM_SIZE - fo)
        try:
            chunk = vm_mem.read_phys(fo, size)
        except Exception:
            fo += size
            continue
        for off in range(0, len(chunk) - PAGE + 1, PAGE):
            if off + E_FF + 8 > len(chunk): break
            e, = struct.unpack_from('<Q', chunk, off + E_FF)
            ok, pdpt = pml4_ok(e)
            if not ok: continue
            density = sum(
                1 for i in range(256)
                if off+i*8+8 <= len(chunk) and (struct.unpack_from('<Q',chunk,off+i*8)[0] & 1)
            )
            if density < 2: continue
            flat_abs = fo + off
            gpa = flat_abs if flat_abs < BELOW else flat_abs + 0x80000000
            n_cands += 1
            ok2, base = test_cr3(gpa, f"scan@{n_cands}")
            if ok2 and not found_cr3:
                found_cr3, module_base = gpa, base
                break
        pct = fo * 100 // vm_mem.RAM_SIZE
        sys.stdout.write(f"\r  {pct}%  {n_cands} candidates  {time.time()-t0:.0f}s  ")
        sys.stdout.flush()
        fo += size
    print(f"\r  scan done: {n_cands} candidates  {time.time()-t0:.0f}s        ")

# ── Result ────────────────────────────────────────────────────────────────────
print()
print("═"*60)
if found_cr3:
    with open('/tmp/fortnite_cr3.txt', 'w') as f: f.write(hex(found_cr3))
    print(f"[SUCCESS] CR3         = {hex(found_cr3)}")
    print(f"          module base = {hex(module_base)}")
    print(f"  Saved to /tmp/fortnite_cr3.txt")
    try:
        gw_raw = vm_mem.read_virt(found_cr3, module_base + GWORLD_RVA, 8)
        if gw_raw:
            gw, = struct.unpack('<Q', gw_raw)
            print(f"  GWorld = {hex(gw)}")
    except: pass
else:
    print("[FAIL] No Fortnite CR3 found.")
    print()
    print("Possible causes:")
    print("  1. Fortnite not fully launched (run from main lobby, not loading screen)")
    print("  2. EAC now hides the PML4 page itself (page not present in physical scan)")
    print("  3. Fortnite's VAs are outside 0x7ff0..0x7fff (unexpected module range)")
