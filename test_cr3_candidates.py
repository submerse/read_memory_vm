#!/usr/bin/env python3
"""
test_cr3_candidates.py — Test specific physical PA candidates as Fortnite CR3.
Run: sudo python3 test_cr3_candidates.py
"""
import sys, struct
sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem

vm_mem.auto_detect()

KNOWN_BASE = 0x7ff724380000   # FortniteClient module (ASLR disabled in VM)
HEAP_START = 0x7fe000000000
HEAP_END   = 0x7ff000000000

candidates = []

# Load from brute-force scan log if available
CAND_LOG = "/tmp/pml4_candidates.txt"
import os
if os.path.exists(CAND_LOG):
    with open(CAND_LOG) as f:
        next(f)  # skip header
        for line in f:
            pa_str = line.split(',')[0].strip()
            try:
                candidates.append(int(pa_str, 16))
            except ValueError:
                pass
    print(f"[+] Loaded {len(candidates)} candidates from {CAND_LOG}")
else:
    # Fallback: hardcoded from last run
    candidates = [0x3ffdb3000, 0x3ffffc000, 0x3ffffd000, 0x3ffffe000, 0x3fffff000]
    print(f"[!] {CAND_LOG} not found, using hardcoded fallback")

# De-duplicate while preserving order
seen = set()
candidates = [c for c in candidates if not (c in seen or seen.add(c))]
print(f"[*] Testing {len(candidates)} unique candidates\n")

def pml4_idx(va):
    return (va >> 39) & 0x1FF

def read_pml4_entry(cr3, idx):
    try:
        return vm_mem.read_u64(cr3 + idx * 8)
    except Exception:
        return None

def pa_sane(pa):
    if pa is None or pa < 0x1000 or pa >= 0x600000000:
        return False
    if 0x80000000 <= pa < 0x100000000:
        return False  # MMIO hole
    return True

print(f"{'CR3 candidate':>20}  {'PML4[0xFF]':>10}  {'PML4[0xFE]':>10}  {'kern':>4}  "
      f"{'MZ':>8}  {'heap_hits':>9}  {'heap_range'}")
print("─" * 110)

for cr3 in candidates:
    e_ff = read_pml4_entry(cr3, 0xFF)
    e_fe = read_pml4_entry(cr3, 0xFE)
    e_k  = read_pml4_entry(cr3, 0x100)  # first kernel-half entry

    ff_ok = bool(e_ff and (e_ff & 1) and pa_sane(e_ff & 0x000FFFFFFFFFF000))
    fe_ok = bool(e_fe and (e_fe & 1) and pa_sane(e_fe & 0x000FFFFFFFFFF000))
    k_ok  = bool(e_k  and (e_k  & 1))

    # Try to read the module MZ header
    mz_data = vm_mem.read_virt(cr3, KNOWN_BASE, 4) if ff_ok else None
    mz = hex(struct.unpack('<I', mz_data)[0]) if mz_data else "---"

    # Probe heap: count hits and find the actual mapped range
    heap_hits  = 0
    first_hit  = None
    last_hit   = None
    if ff_ok:
        for va in range(HEAP_START, HEAP_END, 0x8000000):  # 128MB stride
            if vm_mem.read_virt(cr3, va, 4) is not None:
                heap_hits += 1
                if first_hit is None:
                    first_hit = va
                last_hit = va

    heap_range = f"{hex(first_hit)}-{hex(last_hit)}" if first_hit else "none"

    print(f"  {hex(cr3):>20}  {'ok' if ff_ok else 'NO':>10}  "
          f"{'ok' if fe_ok else 'no':>10}  {'yes' if k_ok else 'no':>4}  "
          f"{mz:>8}  {heap_hits:>9}  {heap_range}")

print()

# If any candidate has heap hits, do a fine-grained probe of its heap range
for cr3 in candidates:
    e_ff = read_pml4_entry(cr3, 0xFF)
    if not (e_ff and (e_ff & 1)):
        continue
    fine_hits = 0
    for va in range(HEAP_START, HEAP_END, 0x8000000):
        if vm_mem.read_virt(cr3, va, 4) is not None:
            fine_hits += 1
    if fine_hits > 3:
        print(f"[+] CR3={hex(cr3)} has {fine_hits} heap hits — doing fine-grained 64MB stride scan:")
        for va in range(HEAP_START, HEAP_END, 0x4000000):
            if vm_mem.read_virt(cr3, va, 4) is not None:
                print(f"    mapped: {hex(va)}")
        print()
