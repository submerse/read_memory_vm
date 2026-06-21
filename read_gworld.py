#!/usr/bin/env python3
"""Try reading GWorld via module CR3 to find the heap VA anchor."""
import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

MODULE_CR3 = 0x16acce000
BASE       = 0x7ff734890000
GWORLD_OFF = 0x16c79c18

gworld_va = BASE + GWORLD_OFF
print(f"Reading GWorld ptr at {hex(gworld_va)} via module CR3 {hex(MODULE_CR3)}…")
raw = vm_mem.read_virt(MODULE_CR3, gworld_va, 8)
if raw is None:
    sys.exit("[!] Cannot read GWorld ptr — GWORLD_OFF may be stale or module CR3 wrong.")

gw, = struct.unpack('<Q', raw)
print(f"[+] GWorld = {hex(gw)}")

if not (0x7f0000000000 <= gw <= 0x7fffffffffff):
    print(f"[!] Value 0x{gw:x} doesn't look like a heap pointer (expected 0x7f…)")
    print(f"    GWORLD_OFF is probably stale — Fortnite was updated.")
    sys.exit(1)

# GWorld points into the heap — find which 1GB region it's in
region = gw & ~((1<<30)-1)
print(f"[+] GWorld is in 1GB region {hex(region)} – {hex(region + (1<<30))}")
print(f"    Use this VA as anchor to find the heap CR3.")

# Save anchor for find_heap_cr3.py
with open('/tmp/fortnite_gworld.txt', 'w') as f:
    f.write(f"{hex(gw)}\n")
print(f"[*] Saved to /tmp/fortnite_gworld.txt")
