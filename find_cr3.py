#!/usr/bin/env python3
"""
find_cr3.py — Reliably find Fortnite's CR3 values.

Filters garbage PML4s via PDPT region count (<500).
Uses bulk read_phys() per table (not per entry) for speed.
Finds module CR3 via MZ header scan, heap CR3 via multi-point probe.

Run: sudo python3 find_cr3.py
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

BELOW      = vm_mem.BELOW_4G_SIZE
RAM_SIZE   = vm_mem.RAM_SIZE
HEAP_START = 0x7fe700000000
HEAP_END   = 0x7fee00000000

# Load module base from file if available, else use last known
try:
    with open('/tmp/fortnite_module_base.txt') as f:
        BASE = int(f.read().strip(), 16)
except:
    BASE = 0x7ff734890000
print(f"[*] Module base = {hex(BASE)}")

def _pml4_ok(e):
    if not e or not (e & 1): return False
    pa = e & 0x000FFFFFFFFFF000
    if pa < 0x1000 or (0x80000000 <= pa < 0x100000000): return False
    if e & (1 << 7): return False
    try: return vm_mem._pa_to_offset(pa) < RAM_SIZE
    except: return False

def _tbl(pa):
    """Read a 4KB page table in one syscall."""
    try:
        return vm_mem.read_phys(vm_mem._pa_to_offset(pa), 4096)
    except:
        return None

def count_regions(gpa):
    """Count valid PDPT entries using bulk reads. Real process: 10–300. Garbage: 500+."""
    pml4 = _tbl(gpa & 0x000FFFFFFFFFF000)
    if not pml4: return 9999
    count = 0
    for i4 in range(256):
        e4, = struct.unpack_from('<Q', pml4, i4 * 8)
        if not (e4 & 1) or (e4 & (1 << 7)): continue
        pdpt = _tbl(e4 & 0x000FFFFFFFFFF000)
        if not pdpt: continue
        for i3 in range(512):
            e3, = struct.unpack_from('<Q', pdpt, i3 * 8)
            if e3 & 1:
                count += 1
                if count > 500:
                    return count
    return count

def probe_heap(gpa, need=8):
    step = (HEAP_END - HEAP_START) // 16
    hits = sum(1 for va in range(HEAP_START, HEAP_END, step)
               if vm_mem.read_virt(gpa, va, 4) is not None)
    return hits >= need

def find_module_base(gpa):
    """Scan ±256MB around BASE for MZ header."""
    lo = BASE - 0x10000000
    hi = BASE + 0x10000000
    for va in range(lo, hi, 0x10000):
        raw = vm_mem.read_virt(gpa, va, 2)
        if raw == b'MZ':
            return va
    return None

print("[*] Scanning physical RAM for Fortnite CR3 (bulk reads — fast)…\n")

t0         = time.time()
module_cr3 = None
module_base = None
heap_cr3   = None
scanned    = 0
candidates = 0

for fo in range(0x1000, RAM_SIZE, 0x1000):
    if fo + 0xFF * 8 + 8 > RAM_SIZE: break
    scanned += 1

    if scanned % 200_000 == 0:
        status = []
        if module_cr3: status.append(f"mod={hex(module_cr3)}")
        if heap_cr3:   status.append(f"heap={hex(heap_cr3)}")
        print(f"  {scanned:,} pages  {time.time()-t0:.0f}s  candidates={candidates}  {', '.join(status) or 'none yet'}")

    try: e = vm_mem.read_u64(fo + 0xFF * 8)
    except: continue
    if not _pml4_ok(e): continue

    gpa = fo if fo < BELOW else fo + 0x80000000

    # Bulk PDPT count — fast, rejects garbage data
    regions = count_regions(gpa)
    if not (5 <= regions <= 500):
        continue

    candidates += 1

    if module_cr3 is None:
        base = find_module_base(gpa)
        if base is not None:
            module_cr3  = gpa
            module_base = base
            print(f"\n[+] Module CR3 = {hex(module_cr3)}  base = {hex(module_base)}  regions={regions}")
            if heap_cr3 is None and probe_heap(gpa):
                heap_cr3 = gpa
                print(f"[+] Same CR3 also maps heap!")

    if heap_cr3 is None and probe_heap(gpa):
        heap_cr3 = gpa
        print(f"[+] Heap CR3   = {hex(heap_cr3)}  regions={regions}")
        if module_cr3 is None:
            base = find_module_base(gpa)
            if base is not None:
                module_cr3  = gpa
                module_base = base
                print(f"[+] Same CR3 also maps module at {hex(module_base)}!")

    if module_cr3 and heap_cr3:
        break

elapsed = time.time() - t0
print(f"\n[*] Done in {elapsed:.0f}s  ({scanned:,} pages, {candidates} real candidates)")

if not heap_cr3 and not module_cr3:
    sys.exit("[!] Nothing found. Is Fortnite running?")

heap_cr3   = heap_cr3   or module_cr3
module_cr3 = module_cr3 or heap_cr3

print(f"    Heap CR3    = {hex(heap_cr3)}")
print(f"    Module CR3  = {hex(module_cr3)}")
if module_base:
    print(f"    Module base = {hex(module_base)}")

with open('/tmp/fortnite_cr3.txt', 'w') as f:
    f.write(f"{hex(heap_cr3)}\n")
with open('/tmp/fortnite_module_cr3.txt', 'w') as f:
    f.write(f"{hex(module_cr3)}\n")
if module_base:
    with open('/tmp/fortnite_module_base.txt', 'w') as f:
        f.write(f"{hex(module_base)}\n")

print(f"\n[*] Saved. Now run: sudo python3 health_check.py")
