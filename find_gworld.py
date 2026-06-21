#!/usr/bin/env python3
"""
find_gworld.py — Find a CR3 that maps the Fortnite module, then read GWorld.

The "heap CR3" used by cam_yaw_scan.py maps 0x7fe... heap but NOT 0x7ff7... module.
This script brute-forces for a CR3 where we can read the module's MZ header,
then reads GWorld = *(BASE + GWORLD_OFF) and saves it for track_pawns.py.

Run once per game session, BEFORE track_pawns.py:
    sudo python3 find_gworld.py
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

BASE       = 0x7ff734890000   # module base (updated 2026-06-20)
GWORLD_OFF = 0x16c79c18       # module RVA for UWorld* global

HEAP_START = 0x7fe700000000
HEAP_END   = 0x7fee00000000

# ── helpers ───────────────────────────────────────────────────────────────────

def _pml4_ok(entry):
    if not entry or not (entry & 1): return False
    pa = entry & 0x000FFFFFFFFFF000
    if pa < 0x1000 or (0x80000000 <= pa < 0x100000000): return False
    if entry & (1 << 7): return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def _probe(cr3, va, n=4):
    return vm_mem.read_virt(cr3, va, n)

def _heap_hits(cr3, need=8):
    """Return True if cr3 maps ≥need probe points across the Fortnite heap range."""
    step = (HEAP_END - HEAP_START) // 16
    hits = sum(1 for va in range(HEAP_START, HEAP_END, step)
               if vm_mem.read_virt(cr3, va, 4) is not None)
    return hits >= need

# ── scan ──────────────────────────────────────────────────────────────────────

print(f"[*] Scanning for CR3 mapping module ({hex(BASE)})...")
print(f"    Fortnite must be running in-match. ~30–120s.\n")

BELOW = vm_mem.BELOW_4G_SIZE
t0 = time.time()
module_cr3 = None
heap_cr3   = None
scanned    = 0

for fo in range(0x1000, vm_mem.RAM_SIZE, 0x1000):
    if fo + 0xFF*8 + 8 > vm_mem.RAM_SIZE: break
    scanned += 1
    if scanned % 100_000 == 0:
        elapsed = time.time() - t0
        found = ('mod=' + hex(module_cr3) if module_cr3 else '') + \
                (' heap=' + hex(heap_cr3) if heap_cr3 else '')
        print(f"  {scanned:,} pages  {elapsed:.0f}s  {found or 'none yet'}")

    try: entry = vm_mem.read_u64(fo + 0xFF*8)
    except: continue
    if not _pml4_ok(entry): continue

    gpa = fo if fo < BELOW else fo + 0x80000000

    if module_cr3 is None:
        raw = _probe(gpa, BASE, 4)
        if raw is not None and raw[:2] == b'MZ':
            module_cr3 = gpa
            print(f"\n[+] Module CR3 = {hex(module_cr3)}  ({scanned:,} pages, {time.time()-t0:.0f}s)")
            if heap_cr3 is None and _heap_hits(gpa):
                heap_cr3 = gpa
                print(f"[+] Same CR3 also maps heap!")

    if heap_cr3 is None:
        if _heap_hits(gpa):
            heap_cr3 = gpa
            print(f"[+] Heap CR3   = {hex(heap_cr3)}")
            if module_cr3 is None:
                raw = _probe(gpa, BASE, 4)
                if raw and raw[:2] == b'MZ':
                    module_cr3 = gpa
                    print(f"[+] Same CR3 also maps module!")

    if module_cr3 and heap_cr3:
        break

print()
if not heap_cr3:
    sys.exit("[!] Heap CR3 not found. Is Fortnite running?")

# Save heap CR3 immediately — even if module CR3 not found yet
with open('/tmp/fortnite_cr3.txt', 'w') as f:
    f.write(f"{hex(heap_cr3)}\n")
print(f"[*] Saved heap CR3 → /tmp/fortnite_cr3.txt")

if not module_cr3:
    print(f"[!] Module CR3 not found (MZ header at {hex(BASE)} not visible).")
    print(f"    GWorld scan skipped. heap CR3 = {hex(heap_cr3)} is saved.")
    print(f"    You can now run: sudo python3 health_check.py")
    sys.exit(0)

# ── read GWorld ───────────────────────────────────────────────────────────────

gworld_ptr_va = BASE + GWORLD_OFF
print(f"[*] Reading GWorld at {hex(gworld_ptr_va)} with module CR3 {hex(module_cr3)}...")

raw = vm_mem.read_virt(module_cr3, gworld_ptr_va, 8)
if raw is None:
    sys.exit(f"[!] Cannot read GWorld ptr at {hex(gworld_ptr_va)}")

gworld, = struct.unpack('<Q', raw)
print(f"[+] GWorld = {hex(gworld)}")

if not (0x7f0000000000 <= gworld <= 0x7fffffffffff):
    print(f"[!] Warning: GWorld {hex(gworld)} looks wrong (expected 0x7f...)")

# Verify GWorld vtable is readable
gw_read_cr3 = heap_cr3
raw2 = vm_mem.read_virt(gw_read_cr3, gworld, 8)
if raw2 is None and gw_read_cr3 != module_cr3:
    raw2 = vm_mem.read_virt(module_cr3, gworld, 8)
    if raw2:
        print(f"[*] GWorld readable with module CR3 (not heap CR3)")
        gw_read_cr3 = module_cr3

if raw2:
    vtable, = struct.unpack('<Q', raw2)
    in_module = (BASE <= vtable < BASE + 0x10000000)
    print(f"[+] GWorld vtable = {hex(vtable)}  {'(in module ✓)' if in_module else '(NOT in module — may be wrong)'}")
else:
    print(f"[!] Cannot verify GWorld vtable — reads may fail downstream")

# ── save ──────────────────────────────────────────────────────────────────────

with open('/tmp/fortnite_cr3.txt', 'w') as f:
    f.write(f"{hex(heap_cr3)}\n")

with open('/tmp/fortnite_module_cr3.txt', 'w') as f:
    f.write(f"{hex(module_cr3)}\n")

with open('/tmp/fortnite_gworld.txt', 'w') as f:
    f.write(f"{hex(gworld)}\n")
    f.write(f"# module_cr3 = {hex(module_cr3)}\n")
    f.write(f"# heap_cr3   = {hex(heap_cr3)}\n")

print(f"\n[*] Saved to /tmp/:")
print(f"    fortnite_cr3.txt        = {hex(heap_cr3)}")
print(f"    fortnite_module_cr3.txt = {hex(module_cr3)}")
print(f"    fortnite_gworld.txt     = {hex(gworld)}")
print(f"\n[*] Now run: sudo python3 track_pawns.py")
