#!/usr/bin/env python3
"""
dump_pml4.py — Show which virtual address ranges FortniteClient's page table maps.
Run: sudo python3 dump_pml4.py [pid]
"""
import sys, struct
sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem
from attach import list_processes

vm_mem.auto_detect()
procs = list_processes()

target_pid = int(sys.argv[1]) if len(sys.argv) > 1 else None
if target_pid:
    fort = next((p for p in procs if p['pid'] == target_pid), None)
else:
    # prefer the highest-PID FortniteClient (most recently started = the game)
    candidates = [p for p in procs if 'FortniteClient' in p['name']]
    fort = max(candidates, key=lambda p: p['pid']) if candidates else None

if not fort:
    sys.exit("[!] Process not found")

print(f"[+] PID={fort['pid']}  name={fort['name']}  raw_cr3={hex(fort['cr3'])}")
kernel_cr3 = fort['cr3'] & 0x000FFFFFFFFFF000
user_cr3   = kernel_cr3 + 0x1000
print(f"    kernel_cr3={hex(kernel_cr3)}  KPTI_user_cr3={hex(user_cr3)}\n")

for label, cr3 in [("kernel_cr3", kernel_cr3), ("KPTI_user_cr3", user_cr3)]:
    print(f"── PML4 entries for {label}={hex(cr3)} ──")
    for idx in range(512):
        entry = vm_mem.read_u64(cr3 + idx * 8)
        if entry and (entry & 1):  # present bit
            va_start = idx << 39
            if idx >= 256:  # kernel half — sign extend
                va_start |= 0xffff000000000000
            print(f"  [{idx:3d}] va={hex(va_start):22s} entry={hex(entry)}")
    print()

# Also try probe_heap for both
def probe(cr3_val, label):
    hits = 0
    for va in range(0x7fe700000000, 0x7fee00000000, 0x8000000):
        if vm_mem.read_virt(cr3_val, va, 4) is not None:
            hits += 1
    print(f"  probe_heap({label}={hex(cr3_val)}): {hits} hits in 0x7fe7…0x7fee range")

probe(kernel_cr3, "kernel")
probe(user_cr3, "KPTI_user")
