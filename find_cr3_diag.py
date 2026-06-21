#!/usr/bin/env python3
"""
find_cr3_diag.py — Collect ALL PML4 candidates and print what each one reads
at several potential Fortnite module bases. Lets us identify which CR3 is
Fortnite and what its current module base is (in case it changed after an update).
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

PAGE  = 0x1000
BELOW = vm_mem.BELOW_4G_SIZE   # 0x80000000
E_FF  = 0xFF * 8

# Known and guessed Fortnite module bases (ASLR disabled but can change on update)
CANDIDATE_BASES = [
    0x7ff724380000,
    0x7ff72e5d0000,
    0x7ff700000000,
    0x7ff720000000,
    0x7ff730000000,
    0x7ff740000000,
]
GWORLD_RVA = 0x16c79c18

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def pml4_entry_ok(e):
    if e is None or not (e & 1) or (e & (1<<7)): return False, None
    p = e & 0x000FFFFFFFFFF000
    return pa_ok(p), p

def read_pa64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def scan_all():
    found = []
    CHUNK = 64 * 1024 * 1024
    SAFE_START = 0x40000000   # skip low kernel pages
    fo = SAFE_START
    t0 = time.time()
    total = vm_mem.RAM_SIZE - SAFE_START
    while fo < vm_mem.RAM_SIZE:
        size = min(CHUNK, vm_mem.RAM_SIZE - fo)
        try:
            chunk = vm_mem.read_phys(fo, size)
        except Exception:
            fo += size
            continue
        for off in range(0, len(chunk) - PAGE + 1, PAGE):
            if off + E_FF + 8 > len(chunk): break
            e, = struct.unpack_from('<Q', chunk, off + E_FF)
            ok, pdpt = pml4_entry_ok(e)
            if not ok: continue
            # density quick check inside chunk
            density = sum(
                1 for i in range(256)
                if off + i*8 + 8 <= len(chunk) and (struct.unpack_from('<Q', chunk, off+i*8)[0] & 1)
            )
            if density < 3: continue
            flat_abs = fo + off
            gpa = flat_abs if flat_abs < BELOW else flat_abs + 0x80000000
            found.append((gpa, pdpt, density))
        pct = (fo - SAFE_START) * 100 // total
        sys.stdout.write(f"\r  scanning… {pct}%  {len(found)} candidates  {time.time()-t0:.0f}s  ")
        sys.stdout.flush()
        fo += size
    print(f"\r  scan done: {len(found)} candidates in {time.time()-t0:.0f}s        ")
    return found

print(f"[*] RAM: {vm_mem.RAM_SIZE//1024//1024//1024}GB  scanning flat ≥0x40000000 …\n")
candidates = scan_all()
candidates.sort(key=lambda x: -x[2])   # sort by density desc

print(f"\n{'='*70}")
print(f"{'CR3 (guest PA)':<22} {'density':>7}  {'module base check'}")
print(f"{'─'*70}")

best = None
for gpa, pdpt, density in candidates:
    # Try each known module base
    results = []
    for base in CANDIDATE_BASES:
        try:
            mz = vm_mem.read_virt(gpa, base, 4)
        except:
            mz = None
        if mz and mz[:2] == b'MZ':
            results.append(f"MZ@{hex(base)} *** FORTNITE ***")
            if best is None:
                best = (gpa, base)
        elif mz:
            results.append(f"{hex(base)}={mz.hex()}")
    summary = "  |  ".join(results) if results else "all unreadable"
    print(f"  {hex(gpa):<20}  d={density:3d}   {summary}")

print(f"{'='*70}")
if best:
    cr3, base = best
    print(f"\n[FOUND] Fortnite CR3 = {hex(cr3)}  module base = {hex(base)}")
    with open('/tmp/fortnite_cr3.txt', 'w') as f: f.write(hex(cr3))
    print(f"  Saved CR3 to /tmp/fortnite_cr3.txt")
    # GWorld
    try:
        gw_raw = vm_mem.read_virt(cr3, base + GWORLD_RVA, 8)
        if gw_raw:
            gw, = struct.unpack('<Q', gw_raw)
            print(f"  GWorld = {hex(gw)}")
    except: pass
else:
    print("\n[FAIL] No Fortnite CR3 found.")
    print("  Is Fortnite running and past the initial startup screen?")
    print("  If module base changed after a game update, paste the output above")
    print("  and look for lines where any base returns 4d5a (= MZ bytes).")
