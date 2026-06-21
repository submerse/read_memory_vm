#!/usr/bin/env python3
"""
find_heap_range.py — Walk the CR3 page table and print all mapped VA regions.
Run this IN A MATCH to find where Fortnite's heap actually lives.
"""
import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.read().strip(), 16)
print(f"CR3 = {hex(CR3)}\n")

BELOW = vm_mem.BELOW_4G_SIZE  # 0x80000000

def read_pa64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

# Walk PML4 → PDPT → PD to find mapped 2MB/1GB regions
# Only user-space (PML4 indices 0–255)
print("Mapped VA regions (user-space, 2MB granularity):\n")
regions = []

for pml4_i in range(256):
    e4 = read_pa64(CR3 + pml4_i * 8)
    if not e4 or not (e4 & 1): continue
    if e4 & (1 << 7): continue  # huge page in PML4, skip
    pdpt_pa = e4 & 0x000FFFFFFFFFF000
    if not pa_ok(pdpt_pa): continue

    for pdpt_i in range(512):
        e3 = read_pa64(pdpt_pa + pdpt_i * 8)
        if not e3 or not (e3 & 1): continue
        if e3 & (1 << 7):  # 1GB huge page
            va = (pml4_i << 39) | (pdpt_i << 30)
            regions.append((va, 1 << 30, "1GB"))
            continue
        pd_pa = e3 & 0x000FFFFFFFFFF000
        if not pa_ok(pd_pa): continue

        run_start = None
        run_count = 0
        for pd_i in range(512):
            e2 = read_pa64(pd_pa + pd_i * 8)
            present = bool(e2 and (e2 & 1))
            va = (pml4_i << 39) | (pdpt_i << 30) | (pd_i << 21)
            if present:
                if run_start is None:
                    run_start = va
                run_count += 1
            else:
                if run_start is not None:
                    regions.append((run_start, run_count * (2 << 20), "2MB×"))
                    run_start = None
                    run_count = 0
        if run_start is not None:
            regions.append((run_start, run_count * (2 << 20), "2MB×"))

# Print and summarise
total_mb = 0
for va, size, tag in regions:
    mb = size // (1024 * 1024)
    total_mb += mb
    print(f"  {hex(va):22s}  +{mb:6d} MB  ({tag})")

print(f"\nTotal mapped: {total_mb} MB across {len(regions)} region(s)")
print()
print("Heap candidates (large regions in 0x7f.. range):")
for va, size, tag in regions:
    if 0x7f0000000000 <= va <= 0x7fffffffffff and size >= 64 * 1024 * 1024:
        print(f"  {hex(va):22s}  +{size//1024//1024} MB  ← use this in pitch_scan SCAN_START")
