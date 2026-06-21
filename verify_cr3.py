#!/usr/bin/env python3
"""Quick CR3 sanity check — reads Fortnite module base MZ header."""
import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.read().strip(), 16)

# ASLR disabled — module base is always the same
MODULE_BASE = 0x7ffca0c00000   # updated 2026-06-21 (was 0x7ffca6c00000 / 0x7ff724380000)
GWORLD_RVA  = 0x16c79c18

print(f"CR3 = {hex(CR3)}")
print()

# 1. MZ header
mz = vm_mem.read_virt(CR3, MODULE_BASE, 4)
if mz and mz[:2] == b'MZ':
    print(f"[PASS] MZ header at {hex(MODULE_BASE)}: {mz.hex()}  ← Fortnite module confirmed")
elif mz:
    print(f"[FAIL] {hex(MODULE_BASE)} = {mz.hex()} — expected MZ, got garbage")
else:
    print(f"[FAIL] {hex(MODULE_BASE)} unreadable — CR3 is wrong or game not running")

# 2. GWorld pointer
gw_raw = vm_mem.read_virt(CR3, MODULE_BASE + GWORLD_RVA, 8)
if gw_raw:
    gw = struct.unpack('<Q', gw_raw)[0]
    if 0x7fe000000000 <= gw <= 0x7fff00000000:
        print(f"[PASS] GWorld = {hex(gw)}  ← valid heap pointer")
    else:
        print(f"[WARN] GWorld = {hex(gw)}  ← unusual range (may be in lobby/loading)")
else:
    print(f"[FAIL] GWorld unreadable at {hex(MODULE_BASE + GWORLD_RVA)}")

# 3. RotationInput (changes per session but should be readable if in-match)
ROT_INPUT = 0x7fec769a1dec  # last session — may be stale
d = vm_mem.read_virt(CR3, ROT_INPUT, 4)
if d:
    v, = struct.unpack('<f', d)
    print(f"[INFO] Last-session RotationInput = {v:+.3f}°  (stale VA, just confirms CR3 walks user-space)")
else:
    print(f"[INFO] Last-session RotationInput unreadable  (expected — heap changes each restart)")
