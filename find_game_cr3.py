#!/usr/bin/env python3
"""
find_game_cr3.py — Find the CR3 that can actually READ Fortnite's game heap.

The vCPU sampling in find_cr3_v2 found 3 CR3s with MZ — but MZ is a shared DLL
mapped in every process. We need the CR3 whose page table maps the GAME HEAP
(the large private allocations only the main game process has).

Strategy:
  1. Sample all vCPU CR3s for 15 seconds (longer, move mouse in-game).
  2. For each unique CR3 + variants (+0x1000 KPTI), test:
       a. MZ readable at module base  (basic sanity)
       b. Large heap region readable  (only main game process has this)
  3. Also do a physical RAM scan looking for PML4 tables that map the heap VA.
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

MODULE_BASE = 0x7ffca0c00000
# Large heap region confirmed by find_heap_range.py — only main process maps this
HEAP_PROBE  = 0x7ffc42a00000
HEAP_PROBE2 = 0x7ffca6600000

BELOW = vm_mem.BELOW_4G_SIZE
PAGE  = 0x1000
E_FF  = 0xFF * 8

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

def test(cr3, label):
    mz = vm_mem.read_virt(cr3, MODULE_BASE, 4)
    if not mz or mz[:2] != b'MZ':
        return False
    h1 = vm_mem.read_virt(cr3, HEAP_PROBE, 8)
    h2 = vm_mem.read_virt(cr3, HEAP_PROBE2, 8)
    heap_ok = (h1 is not None) or (h2 is not None)
    h1s = h1.hex() if h1 else "UNREADABLE"
    h2s = h2.hex() if h2 else "UNREADABLE"
    tag = "*** GAME HEAP READABLE ***" if heap_ok else "heap unreadable (wrong process)"
    print(f"  {label:30s} CR3={hex(cr3):16s}  heap1={h1s}  heap2={h2s}  {tag}")
    return heap_ok

print("=" * 70)
print("Step 1: vCPU CR3 sampling — 15 seconds, move mouse in-game")
print("=" * 70)
sampled = set()
t0 = time.time()
while time.time() - t0 < 15.0:
    try:
        crs = vm_mem.get_vcpu_cr3s()
        sampled.update(crs)
    except: pass
    time.sleep(0.05)

print(f"  Sampled {len(sampled)} unique CR3s: {[hex(c) for c in sorted(sampled)]}\n")

found = None
for cr in sorted(sampled):
    ok = test(cr, f"vCPU")
    if ok and not found: found = cr
    # KPTI variant
    ok2 = test(cr + 0x1000, f"vCPU+0x1000")
    if ok2 and not found: found = cr + 0x1000

# ── Physical scan fallback ────────────────────────────────────────────────────
if not found:
    print()
    print("=" * 70)
    print("Step 2: Physical RAM scan — looking for PML4 that maps game heap")
    print("=" * 70)
    CHUNK = 64 * 1024 * 1024
    fo = 0
    t0 = time.time()
    n = 0
    while fo < vm_mem.RAM_SIZE and not found:
        size = min(CHUNK, vm_mem.RAM_SIZE - fo)
        try: chunk = vm_mem.read_phys(fo, size)
        except:
            fo += size; continue
        for off in range(0, len(chunk) - PAGE + 1, PAGE):
            if off + E_FF + 8 > len(chunk): break
            e, = struct.unpack_from('<Q', chunk, off + E_FF)
            ok, _ = pml4_ok(e)
            if not ok: continue
            flat = fo + off
            gpa = flat if flat < BELOW else flat + 0x80000000
            n += 1
            ok2 = test(gpa, f"scan#{n}")
            if ok2 and not found: found = gpa
        pct = fo * 100 // vm_mem.RAM_SIZE
        sys.stdout.write(f"\r  {pct}%  {n} PML4 candidates  {time.time()-t0:.0f}s  ")
        sys.stdout.flush()
        fo += size
    print(f"\r  scan done: {n} candidates  {time.time()-t0:.0f}s        ")

print()
print("=" * 70)
if found:
    print(f"[SUCCESS] Game CR3 = {hex(found)}")
    with open('/tmp/fortnite_cr3.txt', 'w') as f: f.write(hex(found))
    print(f"  Saved to /tmp/fortnite_cr3.txt")
else:
    print("[FAIL] No CR3 found that can read both MZ and game heap.")
    print("  Try running from INSIDE an active match with mouse movement.")
