#!/usr/bin/env python3
"""
find_cr3_safe.py — Find Fortnite CR3 without touching Windows kernel structures.

Avoids list_processes() / EPROCESS walk / vCPU CR3 sampling — all of which
trigger EAC's kernel driver to BSOD the VM.

Safe approach:
  1. Try cached CR3 from /tmp/fortnite_cr3.txt (if present).
  2. Targeted scan ±4GB around last known CR3 physical address.
  3. Full scan of high-PA RAM only (>= 1GB physical) — skips low-PA kernel pages
     that EAC monitors. Fortnite's PML4 is always at high PA (prev: 0x259327000 ~9.9GB).
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

BELOW    = vm_mem.BELOW_4G_SIZE          # 0x80000000
PAGE     = 0x1000
E_FF     = 0xFF * 8                      # PML4[0xFF] offset in page = 0x7F8
E_FE     = 0xFE * 8
# Fortnite user-space lives in PML4 index 0xFF (covers 0x7f8000000000+)
# So a valid Fortnite PML4 page must have entry[0xFF] present with sane pdpt PA.

PREV_CR3_FILE = '/tmp/fortnite_cr3.txt'
MODULE_BASE   = 0x7ffca0c00000           # FortniteClient-Win64 (updated 2026-06-21)

def pa_ok(pa):
    if pa is None or pa < 0x1000: return False
    if 0x80000000 <= pa < 0x100000000: return False  # MMIO hole
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def read_pa_u64(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return None

def pml4_entry_ok(entry):
    if entry is None or not (entry & 1): return False, None
    if entry & (1 << 7): return False, None           # PS bit invalid in PML4
    pdpt = entry & 0x000FFFFFFFFFF000
    return pa_ok(pdpt), pdpt

def test_cr3(cr3_pa, label):
    if not pa_ok(cr3_pa): return False
    e_ff = read_pa_u64(cr3_pa + E_FF)
    ok, pdpt = pml4_entry_ok(e_ff)
    if not ok:
        return False   # silent — too many false candidates otherwise
    # Count user-space entries as density check
    density = sum(1 for i in range(256) if (read_pa_u64(cr3_pa + i*8) or 0) & 1)
    if density < 3:
        return False
    # CRITICAL: read Fortnite module MZ header — only Fortnite's CR3 can do this
    try:
        mz = vm_mem.read_virt(cr3_pa, MODULE_BASE, 4)
    except:
        mz = None
    is_fortnite = mz is not None and mz[:2] == b'MZ'
    tag = "MZ OK ← FORTNITE" if is_fortnite else f"MZ={'None' if mz is None else mz.hex()} ← not Fortnite"
    print(f"  [{label}] {hex(cr3_pa)}: PML4[0xFF]→{hex(pdpt)}  density={density}  {tag}")
    return is_fortnite

def scan_range(start_flat, end_flat, label):
    """Scan flat RAM offsets [start_flat, end_flat) for candidate PML4 pages."""
    found = []
    CHUNK = 64 * 1024 * 1024
    fo = start_flat
    t0 = time.time()
    total = end_flat - start_flat
    while fo < end_flat:
        size = min(CHUNK, end_flat - fo)
        try:
            chunk = vm_mem.read_phys(fo, size)
        except Exception:
            fo += size
            continue
        for off in range(0, len(chunk) - PAGE + 1, PAGE):
            if off + E_FF + 8 > len(chunk): break
            entry, = struct.unpack_from('<Q', chunk, off + E_FF)
            ok, pdpt = pml4_entry_ok(entry)
            if not ok: continue
            # Convert flat offset → guest PA
            flat_abs = fo + off
            guest_pa = flat_abs if flat_abs < BELOW else flat_abs + 0x80000000
            found.append(guest_pa)
        pct = (fo - start_flat) * 100 // total
        sys.stdout.write(f"\r  {label}: {pct}%  {len(found)} candidates  {time.time()-t0:.0f}s  ")
        sys.stdout.flush()
        fo += size
    print(f"\r  {label}: done — {len(found)} candidates  {time.time()-t0:.0f}s        ")
    return found

# ─────────────────────────────────────────────────────────────────────────────
print(f"[*] RAM size: {vm_mem.RAM_SIZE // 1024 // 1024 // 1024} GB")
print(f"[*] NOT touching EPROCESS / kernel structures / vCPU CR3 — EAC-safe\n")

found_cr3 = None

# ── Step 1: try cached CR3 ────────────────────────────────────────────────────
print("═"*60)
print("Step 1: Try cached CR3")
print("═"*60)
prev_cr3 = None
if os.path.exists(PREV_CR3_FILE):
    try:
        prev_cr3 = int(open(PREV_CR3_FILE).read().strip(), 16)
        print(f"  Cached CR3: {hex(prev_cr3)}")
        if test_cr3(prev_cr3, "cached"):
            found_cr3 = prev_cr3
            print(f"  [REUSE] Cached CR3 still valid!")
    except Exception as e:
        print(f"  [!] Error reading cache: {e}")
else:
    print("  No cached CR3 found.")

# ── Step 2: targeted scan ±4GB around previous CR3 ───────────────────────────
if not found_cr3 and prev_cr3:
    print("\n" + "═"*60)
    print("Step 2: Targeted scan ±4GB around previous CR3")
    print("═"*60)
    # Convert prev_cr3 (guest PA) → flat offset
    prev_flat = prev_cr3 if prev_cr3 < BELOW else prev_cr3 - 0x80000000
    lo = max(0x100000000 - 0x80000000, prev_flat - 4*1024*1024*1024)  # stay above 1GB flat
    hi = min(vm_mem.RAM_SIZE, prev_flat + 4*1024*1024*1024)
    print(f"  Flat range: {hex(lo)}–{hex(hi)}  ({(hi-lo)//1024//1024//1024}GB)")
    cands = scan_range(lo, hi, "targeted")
    for pa in cands:
        if test_cr3(pa, "targeted") and not found_cr3:
            found_cr3 = pa

# ── Step 3: full high-PA scan (skip kernel low pages) ────────────────────────
if not found_cr3:
    print("\n" + "═"*60)
    print("Step 3: Full scan — HIGH PA only (skip low kernel pages EAC monitors)")
    print("═"*60)
    # Skip flat offsets 0–1GB (low PA kernel pages that trigger EAC).
    # Fortnite's PML4 is always at high PA (prev session: 0x259327000 ≈ flat 0x1D9327000).
    SAFE_START_FLAT = 0x40000000   # 1GB flat = skip first 1GB of physical RAM
    print(f"  Scanning flat {hex(SAFE_START_FLAT)}–{hex(vm_mem.RAM_SIZE)}")
    cands = scan_range(SAFE_START_FLAT, vm_mem.RAM_SIZE, "full-high-PA")
    for pa in cands:
        if test_cr3(pa, "full") and not found_cr3:
            found_cr3 = pa

# ── Result ────────────────────────────────────────────────────────────────────
print("\n" + "═"*60)
if found_cr3:
    with open(PREV_CR3_FILE, 'w') as f: f.write(hex(found_cr3))
    print(f"[SUCCESS] CR3 = {hex(found_cr3)}")
    print(f"  Saved to {PREV_CR3_FILE}")
    # Final sanity: GWorld pointer
    try:
        gw_raw = vm_mem.read_virt(found_cr3, MODULE_BASE + 0x16c79c18, 8)
        if gw_raw:
            gw, = struct.unpack('<Q', gw_raw)
            print(f"  GWorld = {hex(gw)}")
    except: pass
else:
    print("[FAIL] No valid Fortnite CR3 found.")
    print("  Try running from a different game state, or the PA changed significantly.")
