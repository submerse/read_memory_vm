#!/usr/bin/env python3
"""
find_data_cr3.py — Find EAC's custom game-data page table by probing for health.

EAC uses a page table separate from EPROCESS.DirectoryTableBase for game heap.
This script scans all physical PML4 candidates and probes Fortnite's known VA
ranges for the current health float, then uses a damage filter to confirm.

Run: sudo python3 find_data_cr3.py
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

BELOW    = vm_mem.BELOW_4G_SIZE
RAM_SIZE = vm_mem.RAM_SIZE
PAGE     = 0x1000

# VA ranges to probe: includes Fortnite EPROCESS regions + old heap range + common heap ranges
PROBE_RANGES = [
    (0x7c80000000,   0x7cc0000000),
    (0x26180000000,  0x26200000000),
    (0x7df480000000, 0x7df4c0000000),
    (0x7df580000000, 0x7df5c0000000),
    (0x7dff40000000, 0x7dff80000000),
    (0x7fe000000000, 0x7fee00000000),   # old Fortnite heap range
    (0x200000000,    0x600000000),      # common large-heap range
    (0x40000000,     0x80000000),
]
# Pages to sample per range (spread evenly)
SAMPLES_PER_RANGE = 8

EPROCESS_CR3 = 0x3a7da4000   # known-good Fortnite EPROCESS CR3
# VAs that must be readable in ANY real Fortnite page table (DLLs / high memory)
ANCHOR_VAS = [0x7ff7c0000000, 0x7fff00000000, 0x7ff580000000]

def _pml4_ok(e):
    if not e or not (e & 1): return False
    pa = e & 0x000FFFFFFFFFF000
    if pa < 0x1000 or (0x80000000 <= pa < 0x100000000): return False
    if e & (1 << 7): return False
    try: return vm_mem._pa_to_offset(pa) < RAM_SIZE
    except: return False

def _tbl(pa):
    try: return vm_mem.read_phys(vm_mem._pa_to_offset(pa), 4096)
    except: return None

def count_regions(gpa):
    """Count valid PDPT entries via bulk reads. Real process: 5–500. Garbage: 500+."""
    pml4 = _tbl(gpa & 0x000FFFFFFFFFF000)
    if not pml4: return 9999
    count = 0
    for i4 in range(256):
        e4, = struct.unpack_from('<Q', pml4, i4*8)
        if not (e4&1) or (e4&(1<<7)): continue
        pdpt = _tbl(e4 & 0x000FFFFFFFFFF000)
        if not pdpt: continue
        for i3 in range(512):
            e3, = struct.unpack_from('<Q', pdpt, i3*8)
            if e3&1:
                count += 1
                if count > 500: return count
    return count

def maps_anchor_vas(cr3, need=2):
    """Return True if cr3 maps ≥need of the known DLL anchor VAs."""
    return sum(1 for va in ANCHOR_VAS
               if vm_mem.read_virt(cr3, va, 4) is not None) >= need

def probe(cr3, target, tol=1.0):
    """Sample pages from known VA ranges. Returns (hit_count, [(va, value)])."""
    hits = []
    for (lo, hi) in PROBE_RANGES:
        step = max(PAGE, (hi - lo) // SAMPLES_PER_RANGE)
        for va in range(lo, hi, step):
            raw = vm_mem.read_virt(cr3, va, PAGE)
            if not raw: continue
            for off in range(0, len(raw) - 4, 4):
                v, = struct.unpack_from('<f', raw, off)
                if math.isfinite(v) and abs(v - target) <= tol:
                    hits.append((va + off, v))
    return hits

health1 = float(input("Enter current health: ").strip())
tol     = 1.0
print(f"\n[*] Scanning {RAM_SIZE//1024//1024//1024}GB for PML4 candidates with {health1} (±{tol})…\n")

t0 = time.time()
phase1 = {}   # cr3 → list of (va, value)
scanned = 0

for fo in range(0x1000, RAM_SIZE, PAGE):
    if fo + 0xFF * 8 + 8 > RAM_SIZE: break
    scanned += 1

    if scanned % 500_000 == 0:
        print(f"  {scanned:,} pages  {time.time()-t0:.0f}s  {len(phase1)} candidates")

    try: e = vm_mem.read_u64(fo + 0xFF * 8)
    except: continue
    if not _pml4_ok(e): continue

    gpa = fo if fo < BELOW else fo + 0x80000000

    # Skip garbage PML4s (too many PDPT regions = random data, not a real process)
    regions = count_regions(gpa)
    if not (5 <= regions <= 500): continue

    hits = probe(gpa, health1, tol)
    if hits:
        phase1[gpa] = hits
        print(f"  [hit] CR3={hex(gpa):20s}  {len(hits)} matches for {health1}")

elapsed = time.time() - t0
print(f"\n[*] Phase 1 done in {elapsed:.0f}s — {len(phase1)} CR3 candidates with value ≈{health1}")

if not phase1:
    sys.exit("[!] No candidates. Make sure you're in an active match.")

def damage_pass(pool, label):
    input(f"\nTake DAMAGE ({label}), then press Enter…")
    h = float(input(f"Health after {label}: ").strip())
    survivors = {}
    for c, _ in pool.items():
        new_hits = probe(c, h, tol)
        if new_hits:
            survivors[c] = new_hits
            print(f"  [+] CR3={hex(c)}  {len(new_hits)} hits for {h}")
    print(f"  {len(survivors)} survive {label}")
    return survivors

survivors = damage_pass(phase1, "damage #1")
if not survivors:
    print("\n[!] No survivors after damage #1.")
    sys.exit(1)

if len(survivors) > 1:
    survivors = damage_pass(survivors, "damage #2")

if not survivors:
    print("\n[!] No survivors after damage #2.")
    sys.exit(1)

best = sorted(survivors.items(), key=lambda x: len(x[1]), reverse=True)[0]
cr3, hits = best
print(f"\n[+] Data CR3 = {hex(cr3)}  (confirmed {len(hits)} hits for {health2})")

with open('/tmp/fortnite_cr3.txt', 'w') as f:
    f.write(f"{hex(cr3)}\n")
print("[*] Saved → /tmp/fortnite_cr3.txt")
print("    Now run: sudo python3 health_check.py")
