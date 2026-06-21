#!/usr/bin/env python3
"""
find_cr3_v3.1 — Fast CR3 picker. Samples vCPU CR3s, validates with:
  1. MZ at known module base (1 read — fast)
  2. Heap page probe: counts actually-readable 4KB pages in 0x7ffc + 0x7ff4 ranges
  3. Optional health float check to confirm winner

No slow physical RAM scan. No full MZ stride scan.
"""
import struct, sys, os, time, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

MODULE_BASE = 0x7ffca0c00000
PAGE = 0x1000

# Heap ranges to probe — stride every 64KB, up to 512 probes per range
PROBE_RANGES = [
    (0x7ffc00000000, 0x7ffd00000000),
    (0x7ff400000000, 0x7ff600000000),
    (0x7ffe00000000, 0x7fff00000000),
]
PROBE_STRIDE = 0x10000   # 64KB
MAX_PROBES   = 512       # per range

def read_f32(cr3, va):
    d = vm_mem.read_virt(cr3, va, 4)
    if not d: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

def probe_heap(cr3):
    readable = 0
    for lo, hi in PROBE_RANGES:
        va, n = lo, 0
        while va < hi and n < MAX_PROBES:
            if vm_mem.read_virt(cr3, va, 4) is not None:
                readable += 1
            va += PROBE_STRIDE
            n += 1
    return readable

# ── Step 1: sample vCPU CR3s ─────────────────────────────────────────────────
print("Sampling vCPU CR3s for 10s — move mouse in-game…")
sampled = set()
t0 = time.time()
while time.time() - t0 < 10.0:
    try: sampled.update(vm_mem.get_vcpu_cr3s())
    except: pass
    time.sleep(0.05)

# add KPTI variants
all_cr3s = sorted(sampled) + [c + 0x1000 for c in sorted(sampled)]
all_cr3s = [c for c in all_cr3s if 0x100000 < c < 0xffffffffffff]
print(f"  {len(sampled)} unique CR3s: {[hex(c) for c in sorted(sampled)]}\n")

# ── Step 2: quick MZ check + heap probe ──────────────────────────────────────
print(f"{'CR3':18s}  {'MZ':6s}  {'heap_pages':10s}  verdict")
print("-" * 55)
results = []
for cr3 in sorted(set(all_cr3s)):
    mz = vm_mem.read_virt(cr3, MODULE_BASE, 2)
    has_mz = mz == b'MZ'
    if not has_mz:
        print(f"  {hex(cr3):16s}  {'NO':6s}  {'—':10s}  skip")
        continue
    hp = probe_heap(cr3)
    print(f"  {hex(cr3):16s}  {'YES':6s}  {hp:10d}  {'*** candidate ***' if hp > 0 else 'no heap (DLL host?)'}")
    results.append((cr3, hp))

# ── Step 3: rank by heap pages ────────────────────────────────────────────────
print()
if not results:
    print("[FAIL] No CR3 with MZ found. Fortnite not running?")
    sys.exit()

results.sort(key=lambda x: -x[1])
best_cr3, best_hp = results[0]

if best_hp == 0:
    print("[WARN] All CR3s have 0 readable heap pages.")
    print("  This means either:")
    print("  1. Fortnite's heap is NOT in 0x7ffc.../0x7ff4... range with this build")
    print("  2. EAC is hiding pages from host reads")
    print()
    print("  Falling back to highest-density CR3 (most DLL entries):")
    # re-rank by density
    density_results = []
    for cr3, _ in results:
        d = sum(1 for i in range(256) if (vm_mem._read_u64_pa(cr3 + i * 8) or 0) & 1)
        density_results.append((cr3, d))
    density_results.sort(key=lambda x: -x[1])
    best_cr3 = density_results[0][0]
    print(f"  → {hex(best_cr3)}  density={density_results[0][1]}")
else:
    print(f"Best candidate by readable heap: CR3 = {hex(best_cr3)}  ({best_hp} pages)")

# ── Step 4: optional health check ─────────────────────────────────────────────
print()
hp_str = input("Enter current health to verify (Enter to skip): ").strip()
if hp_str:
    target = float(hp_str)
    print(f"Scanning readable heap pages for health={target}…")
    found = False
    for lo, hi in PROBE_RANGES:
        va = lo
        while va < hi:
            raw = vm_mem.read_virt(best_cr3, va, PAGE)
            if raw:
                for off in range(0, PAGE - 3, 4):
                    v, = struct.unpack_from('<f', raw, off)
                    if math.isfinite(v) and abs(v - target) < 1.5:
                        print(f"  [FOUND] health={v:.1f} at {hex(va + off)}")
                        found = True
            va += PROBE_STRIDE
    if not found:
        print(f"  health={target} not found in probed heap ranges.")
        print("  CR3 might still be correct — heap location may differ per session.")

# ── Save ───────────────────────────────────────────────────────────────────────
with open('/tmp/fortnite_cr3.txt', 'w') as f:
    f.write(hex(best_cr3))
print(f"\n[SAVED] CR3 = {hex(best_cr3)} → /tmp/fortnite_cr3.txt")
print("  If heap_pages > 0: run change_scan.py for pitch")
print("  If heap_pages = 0: game heap is outside probed ranges — tell Claude")
