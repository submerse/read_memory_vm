#!/usr/bin/env python3
"""Show all 1GB VA regions mapped by the saved heap CR3."""
import sys
sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem
vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    cr3 = int(f.read().strip(), 16)
print(f'CR3 = {hex(cr3)}')

pml4_pa = cr3 & 0x000FFFFFFFFFF000

def r(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return 0

count = 0
for i4 in range(256):
    e4 = r(pml4_pa + i4 * 8)
    if not (e4 & 1) or (e4 & (1 << 7)): continue
    pdpt_pa = e4 & 0x000FFFFFFFFFF000
    for i3 in range(512):
        e3 = r(pdpt_pa + i3 * 8)
        if not (e3 & 1): continue
        va = (i4 << 39) | (i3 << 30)
        print(f'  {hex(va)} – {hex(va + (1 << 30))}')
        count += 1

print(f'\nTotal: {count} mapped 1GB regions')
