#!/usr/bin/env python3
"""Show all mapped regions including page size (1GB/2MB/4KB)."""
import struct, sys
sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem
vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    cr3 = int(f.read().strip(), 16)
print(f'CR3 = {hex(cr3)}\n')

def r8(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return 0

def _tbl(pa):
    try: return vm_mem.read_phys(vm_mem._pa_to_offset(pa), 4096)
    except: return None

pml4 = _tbl(cr3 & ~0xFFF)
if not pml4:
    sys.exit("Can't read PML4")

total_1g = total_2m = total_4k = 0
for i4 in range(256):
    e4, = struct.unpack_from('<Q', pml4, i4*8)
    if not (e4&1) or (e4&(1<<7)): continue
    pdpt = _tbl(e4 & 0x000FFFFFFFFFF000)
    if not pdpt: continue
    for i3 in range(512):
        e3, = struct.unpack_from('<Q', pdpt, i3*8)
        if not (e3&1): continue
        va3 = (i4<<39)|(i3<<30)
        if e3 & (1<<7):
            print(f'  {hex(va3)} – {hex(va3+(1<<30))}  [1GB huge]')
            total_1g += 1
            continue
        pd = _tbl(e3 & 0x000FFFFFFFFFF000)
        if not pd: continue
        for i2 in range(512):
            e2, = struct.unpack_from('<Q', pd, i2*8)
            if not (e2&1): continue
            va2 = va3|(i2<<21)
            if e2 & (1<<7):
                total_2m += 1
            else:
                pt = _tbl(e2 & 0x000FFFFFFFFFF000)
                if not pt: continue
                for i1 in range(512):
                    e1, = struct.unpack_from('<Q', pt, i1*8)
                    if e1&1: total_4k += 1

print(f'\n1GB huge pages : {total_1g}  ({total_1g} GB)')
print(f'2MB huge pages : {total_2m}  ({total_2m*2} MB)')
print(f'4KB pages      : {total_4k}  ({total_4k*4//1024} MB)')
print(f'Total memory   : {total_1g*1024 + total_2m*2 + total_4k*4//1024} MB')
