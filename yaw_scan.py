#!/usr/bin/env python3
"""
yaw_scan.py — Dirty-page yaw scan.
Anchored to region where pitch was found (0x7ff4...).

Phase 1: Hash pages while still.
Phase 2: Spin left/right → re-hash → dirty pages.
Phase 3: Extract f32 in [-180,180] from dirty pages.
Phase 4: Still filter.
Phase 5: Spin again → keep changed values.
Repeat until ≤ 10 candidates, then live watch.
"""
import struct, sys, os, math, time, zlib
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

vm_mem.auto_detect()

with open('/tmp/fortnite_cr3.txt') as f:
    CR3 = int(f.readline().strip(), 16)
print(f"[+] CR3={hex(CR3)}")

PITCH_VA   = 0x7ff4372eab18   # confirmed pitch
# Scan region where pitch was found ± some margin
SCAN_START = 0x7ff000000000
SCAN_END   = 0x7ff600000000
PAGE       = 0x1000
STILL_THRESH = 0.2
MOVE_THRESH  = 1.0

print(f"[+] Pitch anchor: {hex(PITCH_VA)}")
print(f"    Scan range:   {hex(SCAN_START)}–{hex(SCAN_END)} "
      f"({(SCAN_END-SCAN_START)//1024//1024//1024}GB VA)\n")

def countdown(msg, secs, end="GO!"):
    for i in range(secs, 0, -1):
        sys.stdout.write(f"\r  {msg} {i}s…  ")
        sys.stdout.flush()
        time.sleep(1)
    print(f"\r  {end}                          ")

def read_f32(va):
    d = vm_mem.read_virt(CR3, va, 4)
    if d is None: return None
    v, = struct.unpack('<f', d)
    return v if math.isfinite(v) else None

def fmt(v): return f"{v:+8.2f}" if v is not None else "     ---"

def verify_pitch():
    v = read_f32(PITCH_VA)
    return f"{v:+.1f}°" if v is not None else "N/A"

def scan_pages(label):
    pages = {}
    t0 = time.time()
    n = (SCAN_END - SCAN_START) // PAGE
    done = 0
    for pva in range(SCAN_START, SCAN_END, PAGE):
        raw = vm_mem.read_virt(CR3, pva, PAGE)
        done += 1
        if raw is not None:
            pages[pva] = (raw, zlib.crc32(raw))
        if done % 50000 == 0:
            sys.stdout.write(f"\r  {label}: {done*100//n}%  {len(pages):,} mapped  {time.time()-t0:.0f}s")
            sys.stdout.flush()
    print(f"\r  {label}: done — {len(pages):,} mapped pages  {time.time()-t0:.0f}s")
    return pages

# ── Phase 1: baseline ─────────────────────────────────────────────────────────
print(f"Phase 1 — Hold STILL (pitch={verify_pitch()}).\n")
input("  Press Enter then hold still… ")
snap1 = scan_pages("hash1")

# ── Phase 2: spin left/right, re-hash ────────────────────────────────────────
print()
countdown("Phase 2 — Spin LEFT/RIGHT hard — hashing in:", 5, "SPIN and hold when done…")
time.sleep(3)
snap2 = scan_pages("hash2")

dirty = {pva: snap2[pva][0] for pva in snap2
         if pva in snap1 and snap1[pva][1] != snap2[pva][1]}
print(f"  {len(dirty):,} dirty pages")

# Phase 3: extract f32 in [-180,180] from dirty pages
candidates = {}
for pva, raw in dirty.items():
    for off in range(0, len(raw) - 3, 4):
        v, = struct.unpack_from('<f', raw, off)
        if math.isfinite(v) and abs(v) <= 180.0:
            candidates[pva + off] = v

print(f"  {len(candidates):,} f32 in [-180,180] on dirty pages")
print(f"  pitch check: {verify_pitch()}\n")

if not candidates:
    sys.exit("[!] 0 candidates — was Fortnite focused while spinning?")

# ── Alternating STILL / MOVE rounds ──────────────────────────────────────────
rnd = 0
while len(candidates) > 10:
    n_before = len(candidates)
    if rnd % 2 == 0:
        countdown(f"Round {rnd+1} HOLD STILL in:", 3, "HOLD STILL…")
        snap_a = {va: read_f32(va) for va in candidates}
        time.sleep(3)
        kept = {}
        for va, v_a in snap_a.items():
            v_b = read_f32(va)
            if v_b is not None and v_a is not None:
                d = abs(v_b - v_a)
                if d > 180: d = 360 - d
                if d < STILL_THRESH:
                    kept[va] = v_b
        print(f"  → {len(kept):,} stable  (dropped {n_before-len(kept):,})")
    else:
        countdown(f"Round {rnd+1} SPIN LEFT/RIGHT in:", 3, "SPIN!")
        snap_a = {va: read_f32(va) for va in candidates}
        time.sleep(3)
        kept = {}
        for va, v_a in snap_a.items():
            v_b = read_f32(va)
            if v_b is not None and v_a is not None:
                d = abs(v_b - v_a)
                if d > 180: d = 360 - d
                if d >= MOVE_THRESH:
                    kept[va] = v_b
        print(f"  → {len(kept):,} changed  (dropped {n_before-len(kept):,})")
    candidates = kept
    print(f"  Total: {len(candidates):,}   pitch={verify_pitch()}\n")
    rnd += 1
    if not candidates:
        sys.exit("[!] 0 candidates")

# ── Results ───────────────────────────────────────────────────────────────────
print(f"\n{'='*60}")
print(f"[*] {len(candidates)} yaw candidate(s):")
for va in sorted(candidates):
    dist_mb = (va - PITCH_VA) / (1024*1024)
    print(f"  {hex(va):22s}  = {candidates[va]:+.3f}°  (pitch+{dist_mb:+.1f}MB)")
print('='*60)

# ── Live watch ────────────────────────────────────────────────────────────────
print("\n[WATCH] Spin left/right. Yaw tracks horizontally. Ctrl+C when identified.\n")
watch = sorted(candidates.keys())
sep = "─" * 76
try:
    while True:
        time.sleep(0.15)
        print(sep)
        p = read_f32(PITCH_VA)
        print(f"  [PITCH ref]  {hex(PITCH_VA):22s}  = {fmt(p)}")
        for va in watch:
            v   = read_f32(va)
            vm4 = read_f32(va-4)
            vp4 = read_f32(va+4)
            dist_mb = (va - PITCH_VA) / (1024*1024)
            print(f"  {hex(va):22s}  [-4]={fmt(vm4)}  [+0]={fmt(v)}  [+4]={fmt(vp4)}  ({dist_mb:+.1f}MB from pitch)")
except KeyboardInterrupt:
    pass

print("\n")
ans = input("Yaw VA (hex): ").strip()
if ans:
    try:
        y = int(ans, 16)
        with open('/tmp/fortnite_yaw_gpa.txt', 'w') as f: f.write(hex(y))
        yv = read_f32(y)
        dist_mb = (y - PITCH_VA) / (1024*1024)
        print(f"[*] yaw_va={hex(y)}  value={fmt(yv)}  ({dist_mb:+.1f}MB from pitch)")
    except: print("[!] invalid hex")
