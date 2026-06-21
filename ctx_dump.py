#!/usr/bin/env python3
"""
ctx_dump.py — 3-phase still/spin/still scan around RotationInput anchor.
Scans both f32 and f64. ±256KB window.

IMPORTANT: Must be run in an ACTIVE MATCH (not lobby).
In the lobby the 3D camera is locked — only the UI cursor moves.
ControlRotation only updates when in a live game.
"""
import sys, struct, math, time
sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.readline().strip(), 16)
print(f"[+] CR3={hex(CR3)}\n")

ANCHOR = 0x7fec769a1dec   # RotationInput — confirmed oscillates-to-zero with mouse
RADIUS = 256 * 1024       # ±256KB

def read_f32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if d is None: return None
    v, = struct.unpack('<f', d)
    return v if (math.isfinite(v) and abs(v) <= 360.0) else None

def read_f64(va):
    d = vm_mem.read_virt(CR3, va, 8)
    if d is None: return None
    v, = struct.unpack('<d', d)
    return v if (math.isfinite(v) and abs(v) <= 360.0) else None

def rdval(va, kind):
    return read_f64(va) if kind == 'f64' else read_f32(va)

def wrap_delta(a, b):
    d = abs(b - a)
    return 360 - d if d > 180 else d

# Build watch list: f32 at 4B alignment, f64 at 8B alignment
base = (ANCHOR - RADIUS) & ~7
end  = ANCHOR + RADIUS
print(f"Scanning {hex(base)}–{hex(end)} ({RADIUS*2//1024}KB window)…")

seen_va = set()
watch = []  # list of (va, kind)
for va in range(base, end, 4):
    v = read_f32(va)
    if v is not None:
        watch.append((va, 'f32'))
        seen_va.add(va)
# f64 at 8B alignment, skip if already covered by f32
for va in range(base, end, 8):
    v = read_f64(va)
    if v is not None and va not in seen_va:
        watch.append((va, 'f64'))

f32_count = sum(1 for _, k in watch if k == 'f32')
f64_count = sum(1 for _, k in watch if k == 'f64')
print(f"  {f32_count:,} f32  +  {f64_count:,} f64  candidates in [-360,360]")
print()

def snapshot(cands):
    return {va: rdval(va, kind) for va, kind in cands}

# ── Phase 1: STILL baseline ───────────────────────────────────────────────────
print("━"*52)
print("NOTE: Must be in an ACTIVE MATCH for this to work!")
print("━"*52)
print("Phase 1 — HOLD STILL. Don't move. (6 seconds)")
print("━"*52)
time.sleep(1)
snap_s1a = snapshot(watch)
time.sleep(5)
snap_s1b = snapshot(watch)

stable = [(va, k) for va, k in watch
          if snap_s1a.get(va) is not None and snap_s1b.get(va) is not None
          and wrap_delta(snap_s1a[va], snap_s1b[va]) < 0.15]
print(f"  {len(stable):,} stable while still (drift < 0.15°)\n")

# ── Phase 2: SPIN ─────────────────────────────────────────────────────────────
print("━"*52)
print("Phase 2 — SPIN MOUSE FAST in all directions! (5 seconds)")
print("━"*52)
snap_spin_before = snapshot(stable)
time.sleep(5)
snap_spin_after  = snapshot(stable)

moved = {}
for va, k in stable:
    a = snap_spin_before.get(va)
    b = snap_spin_after.get(va)
    if a is not None and b is not None and wrap_delta(a, b) >= 0.5:
        moved[va] = (k, a, b)
print(f"  {len(moved):,} changed ≥ 0.5° during spin\n")

# ── Phase 3: STILL again ──────────────────────────────────────────────────────
print("━"*52)
print("Phase 3 — HOLD STILL again. Don't move. (5 seconds)")
print("━"*52)
moved_items = [(va, k) for va, (k, _, _) in moved.items()]
time.sleep(1)
snap_s3a = snapshot(moved_items)
time.sleep(4)
snap_s3b = snapshot(moved_items)

cumulative = {}
for va, (k, before_spin, after_spin) in moved.items():
    c1 = snap_s3a.get(va)
    c2 = snap_s3b.get(va)
    if c1 is None or c2 is None: continue
    # Cumulative: stable in phase3 AND still away from original value
    if wrap_delta(c1, c2) < 0.5 and wrap_delta(before_spin, c2) >= 0.5:
        cumulative[va] = (k, before_spin, after_spin, c2)

print(f"  {len(cumulative):,} held new value after spin (cumulative)\n")

# ── Results ───────────────────────────────────────────────────────────────────
print("═"*60)
if not cumulative:
    print("[!] No cumulative angles found.")
    print("    → Are you in an ACTIVE MATCH (not lobby)?")
    print("    → Try spinning harder / longer")
else:
    print(f"CUMULATIVE ANGLE CANDIDATES ({len(cumulative)}):")
    print(f"  {'offset':>8}  {'type':4}  {'VA':22}  {'still1':>8}  {'after':>8}  {'still2':>8}")
    print("  " + "─"*66)
    for va in sorted(cumulative):
        k, b1, sp, b3 = cumulative[va]
        off = va - ANCHOR
        print(f"  {off:>+8}  {k:4}  {hex(va):22}  {b1:>+8.2f}°  {sp:>+8.2f}°  {b3:>+8.2f}°")

    print()
    print("── FRotator / FRotator3d pattern check ──")
    vas = sorted(cumulative)
    for i in range(len(vas) - 2):
        k0 = cumulative[vas[i]][0]
        step = 8 if k0 == 'f64' else 4
        if vas[i+1] == vas[i]+step and vas[i+2] == vas[i]+step*2:
            _,_,_,c0 = cumulative[vas[i]]
            _,_,_,c1 = cumulative[vas[i+1]]
            _,_,_,c2 = cumulative[vas[i+2]]
            print(f"  *** {k0} FRotator at {hex(vas[i])}: "
                  f"[{c0:+.2f}°] [{c1:+.2f}°] [{c2:+.2f}°]")

print()
print("Live watch — move camera, Ctrl+C to stop.\n")
survivors = [(va, k) for va, (k,_,_,_) in cumulative.items()]
ref_items = [(0x7fec769a1dec, 'f32'), (0x7fec769a1de4, 'f32')]
all_watch = {va: k for va, k in survivors + ref_items}

prev = {va: rdval(va, k) for va, k in all_watch.items()}
print(f"  {'offset':>8}  {'type':4}  {'VA':22}  {'value':>10}  {'delta':>8}")
print("  " + "─"*56)
try:
    while True:
        time.sleep(0.05)
        for va, k in sorted(all_watch.items()):
            v = rdval(va, k)
            if v is None: continue
            p = prev.get(va)
            if p is None:
                prev[va] = v; continue
            dy = v - p
            if dy > 180: dy -= 360
            if dy < -180: dy += 360
            if abs(dy) > 0.2:
                tag = " [REF-DELTA]" if va in {r[0] for r in ref_items} else " *** CUMUL"
                off = va - ANCHOR
                print(f"  {off:>+8}  {k:4}  {hex(va):22}  {v:>+10.3f}°  {dy:>+8.3f}°{tag}")
            prev[va] = v
except KeyboardInterrupt:
    pass
print("\n[*] Done.")
