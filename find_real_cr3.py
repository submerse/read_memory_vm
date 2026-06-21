#!/usr/bin/env python3
"""
find_real_cr3.py — Find the real CR3 for FortniteClient despite EAC DTB obfuscation.

The DTB from EPROCESS.DirectoryTableBase points to garbage (EAC fake). This script
tries four strategies in order to find the real page table physical address:
  1. EPROCESS+0x030 (UserDirectoryTableBase — EAC may not patch this field)
  2. Scan EPROCESS offsets 0x020-0x0A0 for any qword that looks like a real PML4
  3. Check vCPU-sampled CR3s for a valid PML4 that maps 0x7fe... addresses
  4. Brute-force physical RAM scan — walk every physical page, check for Fortnite PML4
"""

import sys, struct, os, time
sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem
from attach import list_processes

vm_mem.auto_detect()

# ── RAM size estimation ──────────────────────────────────────────────────────
def get_ram_pages():
    """Return total number of physical RAM pages (approximate, via QEMU mem file size)."""
    try:
        pid = vm_mem.QEMU_PID
        maps_path = f"/proc/{pid}/maps"
        largest = 0
        with open(maps_path) as f:
            for line in f:
                parts = line.split()
                if len(parts) < 6 and 'rw' in (parts[1] if len(parts) > 1 else ''):
                    start, end = [int(x, 16) for x in parts[0].split('-')]
                    largest = max(largest, end - start)
        # guest RAM in QEMU: the big anon rw mapping, minus any guard pages
        return largest // 0x1000
    except Exception:
        return 4 * 1024 * 1024  # assume 16GB / 4KB = 4M pages

# better: use the mmap size stored in vm_mem
if hasattr(vm_mem, 'RAM_SIZE'):
    MAX_PA_PAGES = vm_mem.RAM_SIZE // 0x1000
else:
    # estimate: QEMU /proc/<pid>/maps largest mapping
    MAX_PA_PAGES = get_ram_pages()

# Account for MMIO hole: addresses 0x80000000–0xFFFFFFFF are not RAM.
# vm_mem uses: pa < 0x80000000 → flat offset pa; else → 0x80000000 + (pa - 0x100000000)
# So max PA with N RAM pages:  0x100000000 + (N - 0x80000) * 0x1000  (approx)
print(f"[*] Estimated RAM pages: {MAX_PA_PAGES:,}  ({MAX_PA_PAGES * 4 // 1024 // 1024} GB)")

# ── PML4 validity test ───────────────────────────────────────────────────────
FORTNITE_PML4_IDX = 0xFF     # covers VA range 0x7f8000000000–0x7fffffff ffff
MODULE_PML4_IDX   = 0xFF     # module at 0x7ff7... → same PML4 index 0xFF
KNOWN_BASE        = 0x7ff724380000  # FortniteClient-Win64 module base (ASLR disabled)

def pa_in_ram(pa):
    """Return True if guest PA is valid (not in MMIO hole, within RAM flat range)."""
    if pa is None or pa < 0x1000:
        return False
    if 0x80000000 <= pa < 0x100000000:
        return False  # MMIO hole
    try:
        offset = vm_mem._pa_to_offset(pa)
        return offset < vm_mem.RAM_SIZE
    except ValueError:
        return False

def read_pml4_entry(cr3_pa, pml4_idx):
    """Read one PML4 entry from a page table at GUEST PHYSICAL ADDRESS cr3_pa."""
    try:
        return vm_mem._read_u64_pa(cr3_pa + pml4_idx * 8)
    except Exception:
        return None

def pml4_entry_sane(entry):
    """Return (ok, pdpt_pa) — True if entry looks like a real PTE."""
    if entry is None or not (entry & 1):
        return False, None
    pdpt_pa = entry & 0x000FFFFFFFFFF000
    if not pa_in_ram(pdpt_pa):
        return False, None
    if entry & (1 << 7):   # PS bit — not valid in a PML4 entry
        return False, None
    return True, pdpt_pa

def test_cr3(cr3_pa, label):
    """
    Test if cr3_pa (GUEST PHYSICAL ADDRESS) is a valid page table for Fortnite.
    read_virt already uses _read_u64_pa internally, so cr3_pa as guest PA is correct.
    """
    if not pa_in_ram(cr3_pa):
        print(f"  [{label}] {hex(cr3_pa)}: outside RAM, skip")
        return False

    entry_ff = read_pml4_entry(cr3_pa, FORTNITE_PML4_IDX)
    ok, pdpt_pa = pml4_entry_sane(entry_ff)
    if not ok:
        print(f"  [{label}] {hex(cr3_pa)}: PML4[0xFF]={hex(entry_ff) if entry_ff is not None else 'None'} — BAD")
        return False

    # Try to read the known module base address (MZ header)
    val = vm_mem.read_virt(cr3_pa, KNOWN_BASE, 4)
    mz = "MZ? " + hex(struct.unpack('<I', val)[0]) if val else "unreadable"

    # Count present user-space PML4 entries (rough density check)
    user_count = sum(
        1 for i in range(256)
        if (lambda e: e is not None and bool(e & 1))(read_pml4_entry(cr3_pa, i))
    )

    print(f"  [{label}] {hex(cr3_pa)}: PML4[0xFF] OK → pdpt={hex(pdpt_pa)}"
          f"  user_entries={user_count}  module@base={mz}")

    # Quick heap probe
    heap_hits = sum(
        1 for va in range(0x7fe700000000, 0x7fee00000000, 0x8000000)
        if vm_mem.read_virt(cr3_pa, va, 4) is not None
    )
    print(f"           heap_hits={heap_hits} (in 0x7fe7…0x7fee, stride 128MB)")

    return heap_hits > 0

# ─────────────────────────────────────────────────────────────────────────────
# Find Fortnite EPROCESS physical address
# ─────────────────────────────────────────────────────────────────────────────
procs = list_processes()
fort = next((p for p in procs if p['pid'] == 14464), None)
if not fort:
    fort = max((p for p in procs if 'FortniteClient' in p['name']), key=lambda p: p['pid'], default=None)
if not fort:
    sys.exit("[!] Fortnite process not found")

ep_pa    = fort.get('ep_pa') or fort.get('eproc_pa')
raw_dtb  = fort['cr3']
masked   = raw_dtb & 0x000FFFFFFFFFF000

print(f"\n[+] PID={fort['pid']}  ep_pa={hex(ep_pa) if ep_pa else 'unknown'}")
print(f"    raw_dtb={hex(raw_dtb)}  masked={hex(masked)}\n")

found_cr3 = None

# ─────────────────────────────────────────────────────────────────────────────
# Strategy 1: EPROCESS field scan (offsets +0x020 to +0x0A0)
# ─────────────────────────────────────────────────────────────────────────────
print("═" * 60)
print("Strategy 1: Scan EPROCESS pointer-like fields as potential CR3")
print("═" * 60)
if ep_pa:
    print(f"  Dumping EPROCESS+0x020..0x0B0 at pa={hex(ep_pa)}:")
    for off in range(0x020, 0x0B0, 8):
        raw = vm_mem.read_u64(ep_pa + off)
        if raw:
            print(f"    +{hex(off):5s} = {hex(raw)}")
    print()
    for off in range(0x020, 0x0B0, 8):
        val = vm_mem.read_u64(ep_pa + off)
        if val is None:
            continue
        # Mask away EAC bit 62 and any other high bits
        for mask in [0x000FFFFFFFFFF000, 0x0000FFFFFFFFF000, ~(1 << 62)]:
            candidate = val & mask & 0x000FFFFFFFFFF000
            if candidate < 0x1000:
                continue
            if not pa_in_ram(candidate):
                continue
            entry = read_pml4_entry(candidate, FORTNITE_PML4_IDX)
            ok, pdpt_pa = pml4_entry_sane(entry)
            if ok:
                print(f"  EPROCESS+{hex(off)}: raw={hex(val)}  candidate={hex(candidate)} → PML4[0xFF] OK!")
                if test_cr3(candidate, f"ep+{hex(off)}") and not found_cr3:
                    found_cr3 = candidate
                break
else:
    print("  [!] ep_pa not available")

# ─────────────────────────────────────────────────────────────────────────────
# Strategy 2: vCPU sampled CR3s
# ─────────────────────────────────────────────────────────────────────────────
print("\n" + "═" * 60)
print("Strategy 2: vCPU sampled CR3s")
print("═" * 60)
sampled = set()
t0 = time.time()
while time.time() - t0 < 5.0 and len(sampled) < 20:
    crs = vm_mem.get_vcpu_cr3s()
    sampled.update(crs)
print(f"  Sampled CRs ({len(sampled)} unique): {[hex(c) for c in sorted(sampled)]}")

for cr in sorted(sampled):
    if test_cr3(cr, "vCPU") and not found_cr3:
        found_cr3 = cr

# Also try: each vCPU CR + 0x1000 (KPTI user page table at kernel+0x1000)
print("\n  Also testing vCPU_cr3 + 0x1000 variants:")
for cr in sorted(sampled):
    candidate = cr + 0x1000
    if not pa_in_ram(candidate):
        continue
    ok, _ = pml4_entry_sane(read_pml4_entry(candidate, FORTNITE_PML4_IDX))
    if ok:
        if test_cr3(candidate, f"vCPU+0x1000") and not found_cr3:
            found_cr3 = candidate

# ─────────────────────────────────────────────────────────────────────────────
# Strategy 3: Brute-force physical RAM scan
# ─────────────────────────────────────────────────────────────────────────────
if not found_cr3:
    print("\n" + "═" * 60)
    print("Strategy 3: Physical RAM brute-force scan for valid PML4 tables")
    print("  (checking every physical page for PML4[0xFF] present + sane pdpt)")
    print("═" * 60)

    found_pml4s = []
    t0 = time.time()
    CAND_LOG = "/tmp/pml4_candidates.txt"
    BELOW = vm_mem.BELOW_4G_SIZE   # 0x80000000
    CHUNK = 64 * 1024 * 1024       # 64 MB — same as pitch scanner (safe, ~250 pread calls)
    PAGE  = 0x1000
    E_FF  = FORTNITE_PML4_IDX * 8  # byte offset of PML4[0xFF] within a page = 0x7F8
    E_FE  = 0xFE * 8
    E_100 = 0x100 * 8

    pages_checked = 0

    with open(CAND_LOG, 'w') as clog:
        clog.write("guest_pa,ff_ok,fe_ok,kernel\n")
        fo = 0
        while fo < vm_mem.RAM_SIZE:
            size = min(CHUNK, vm_mem.RAM_SIZE - fo)
            try:
                chunk = vm_mem.read_phys(fo, size)
            except Exception:
                fo += size
                continue

            # Walk 4KB pages inside this chunk
            for page_off in range(0, len(chunk) - PAGE + 1, PAGE):
                if page_off + E_FF + 8 > len(chunk):
                    break
                entry, = struct.unpack_from('<Q', chunk, page_off + E_FF)
                pages_checked += 1
                ok, pdpt_pa = pml4_entry_sane(entry)
                if not ok:
                    continue
                # Check neighbours in the same chunk if available
                entry_fe  = struct.unpack_from('<Q', chunk, page_off + E_FE)[0]  if page_off + E_FE  + 8 <= len(chunk) else None
                entry_100 = struct.unpack_from('<Q', chunk, page_off + E_100)[0] if page_off + E_100 + 8 <= len(chunk) else None
                ok2            = pml4_entry_sane(entry_fe)[0]
                kernel_present = bool(entry_100 and (entry_100 & 1))
                # flat offset → guest PA
                guest_pa = (fo + page_off) if (fo + page_off) < BELOW else (fo + page_off) + 0x80000000
                line = (f"  CANDIDATE guest_pa={hex(guest_pa)}"
                        f"  PML4[0xFF]OK"
                        f"  PML4[0xFE]={'ok' if ok2 else 'no'}"
                        f"  kernel_half={'present' if kernel_present else 'absent'}")
                print(line)
                clog.write(f"{hex(guest_pa)},{ok},{ok2},{kernel_present}\n")
                clog.flush()
                found_pml4s.append(guest_pa)

            elapsed = time.time() - t0
            pct = fo * 100 // vm_mem.RAM_SIZE
            sys.stdout.write(f"\r  {pct}%  {pages_checked:,} pages  {len(found_pml4s)} candidates  {elapsed:.0f}s")
            sys.stdout.flush()
            fo += size

    print(f"\n  Scan complete: {pages_checked:,} pages in {time.time()-t0:.1f}s")
    print(f"  All {len(found_pml4s)} candidates saved to {CAND_LOG}")

    for pa in found_pml4s:
        if test_cr3(pa, "brute") and not found_cr3:
            found_cr3 = pa

# ─────────────────────────────────────────────────────────────────────────────
# Result
# ─────────────────────────────────────────────────────────────────────────────
print("\n" + "═" * 60)
if found_cr3:
    print(f"[SUCCESS] Real Fortnite CR3 = {hex(found_cr3)}")
    print(f"  Update cam_yaw_scan.py and scan_heap_cam.py with: CR3 = {hex(found_cr3)}")
    # Save for other scripts
    with open('/tmp/fortnite_cr3.txt', 'w') as f:
        f.write(hex(found_cr3))
    print(f"  Saved to /tmp/fortnite_cr3.txt")
else:
    print("[FAIL] No valid Fortnite CR3 found via any strategy.")
    print("  EAC may be using a non-standard mechanism.")
    print("  Possible next step: kernel driver / hypervisor introspection")
