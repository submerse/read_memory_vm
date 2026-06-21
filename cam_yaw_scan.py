#!/usr/bin/env python3
"""
cam_yaw_scan.py — Camera rotation finder via virtual-memory page-dirty scan.

Scans the game's heap VA range (not physical RAM) using CR3.
Auto-timed alternating STILL / MOVE rounds — no Enter presses during rounds.

Phase 1 : Hash all mapped pages in heap range while still.
MOVE     : User moves mouse → rehash → extract f32 from dirty pages only.
Rounds   : Countdown → STILL 3s (snapshot A → wait → snapshot B, keep stable)
           Countdown → MOVE  3s (snapshot A → wait → snapshot B, keep changed)
           Repeat until ≤ 20 candidates.
Watch    : Live values — identify pitch/yaw by moving camera.

Run: sudo python3 cam_yaw_scan.py
"""

import struct, sys, os, math, time, zlib
from collections import defaultdict

sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

PAGE_SIZE    = 0x1000
SCAN_START   = 0x7fe700000000
SCAN_END     = 0x7fee00000000

STILL_THRESH = 0.2   # max drift (°) to count as "still"  — 0.05° confirmed working 2026-06-19
MOVE_THRESH  = 0.3   # min change (°) to count as "moved"
WINDOW       = 3.0   # seconds per still/move window


def countdown(msg, secs=3, end_msg="GO!"):
    for i in range(secs, 0, -1):
        sys.stdout.write(f"\r  {msg} {i}…  ")
        sys.stdout.flush()
        time.sleep(1)
    sys.stdout.write(f"\r  {end_msg}                  \n")
    sys.stdout.flush()


# ── CR3 ───────────────────────────────────────────────────────────────────────

def probe_heap(cr3):
    return sum(1 for va in range(SCAN_START, SCAN_END, 0x8000000)
               if vm_mem.read_virt(cr3, va, 4) is not None)

def _pml4_ok(entry):
    if not entry or not (entry & 1): return False
    pa = entry & 0x000FFFFFFFFFF000
    if pa < 0x1000 or (0x80000000 <= pa < 0x100000000): return False
    if entry & (1 << 7): return False
    try: return vm_mem._pa_to_offset(pa) < vm_mem.RAM_SIZE
    except: return False

def find_cr3():
    BELOW = vm_mem.BELOW_4G_SIZE
    for (t0, t1) in [(0x1000, 0x1000000), (0x1000000, 0x10000000), (0x10000000, vm_mem.RAM_SIZE)]:
        print(f"  Scanning {hex(t0)}–{hex(t1)} for CR3…")
        for fo in range(t0, t1, 0x1000):
            if fo + 0xFF*8+8 > vm_mem.RAM_SIZE: break
            try: entry = vm_mem.read_u64(fo + 0xFF*8)
            except: continue
            if not _pml4_ok(entry): continue
            gpa = fo if fo < BELOW else fo + 0x80000000
            if probe_heap(gpa) > 0:
                print(f"  [+] CR3={hex(gpa)}")
                with open('/tmp/fortnite_cr3.txt', 'w') as f: f.write(f"{hex(gpa)}\n")
                return gpa
    return None


# ── Page snapshot ─────────────────────────────────────────────────────────────

def snapshot(cr3, page_cands, vset):
    snap = {}
    for page_va, items in page_cands.items():
        raw = vm_mem.read_virt(cr3, page_va, PAGE_SIZE)
        if raw is None: continue
        for off, va in items:
            if va not in vset or off + 4 > len(raw): continue
            v, = struct.unpack_from('<f', raw, off)
            if math.isfinite(v) and abs(v) <= 181.0:
                snap[va] = v
    return snap

def rebuild_pc(page_cands, vset):
    out = defaultdict(list)
    for pv, items in page_cands.items():
        kept = [(o, va) for o, va in items if va in vset]
        if kept: out[pv] = kept
    return out


# ── Dirty scan ────────────────────────────────────────────────────────────────

def dirty_scan(cr3):
    print("[HASH 1] Hold STILL. Hashing mapped pages in heap range…")
    t0 = time.time()
    before = {}
    n_pages = (SCAN_END - SCAN_START) // PAGE_SIZE
    scanned = 0
    for page_va in range(SCAN_START, SCAN_END, PAGE_SIZE):
        raw = vm_mem.read_virt(cr3, page_va, PAGE_SIZE)
        scanned += 1
        if raw is not None:
            before[page_va] = zlib.crc32(raw)
        if scanned % 20000 == 0:
            sys.stdout.write(f"\r  {scanned}/{n_pages}  {len(before):,} mapped  {time.time()-t0:.0f}s")
            sys.stdout.flush()
    print(f"\r  Done — {len(before):,} mapped pages  {time.time()-t0:.0f}s")

    print("\n[MOVE] Move mouse in all directions for a few seconds, stop, then press Enter.")
    input("→ ")

    print("[HASH 2] Stay still while re-hashing…")
    t0 = time.time()
    dirty = {}
    scanned = 0
    for page_va, crc_before in before.items():
        raw = vm_mem.read_virt(cr3, page_va, PAGE_SIZE)
        scanned += 1
        if raw is not None and zlib.crc32(raw) != crc_before:
            dirty[page_va] = raw
        if scanned % 20000 == 0:
            sys.stdout.write(f"\r  {scanned}/{len(before)}  {len(dirty)} dirty  {time.time()-t0:.0f}s")
            sys.stdout.flush()
    print(f"\r  Done — {len(dirty)} dirty pages  {time.time()-t0:.0f}s")

    if not dirty:
        print("  [!] No dirty pages. Was the mouse moving in-game?")
        return defaultdict(list), {}

    page_cands = defaultdict(list)
    values = {}
    for page_va, raw in dirty.items():
        for off in range(0, len(raw) - 3, 4):
            v, = struct.unpack_from('<f', raw, off)
            if math.isfinite(v) and abs(v) <= 180.0:
                va = page_va + off
                page_cands[page_va].append((off, va))
                values[va] = v

    print(f"  {len(values):,} candidates on {len(page_cands):,} dirty pages\n")
    return page_cands, values


# ── Auto-timed still / move rounds ───────────────────────────────────────────

def do_still_round(cr3, page_cands, values, rnd):
    vset = set(values)
    countdown(f"Round {rnd} HOLD STILL — starting in:", 3, "HOLD STILL — don't move!")
    snap_a = snapshot(cr3, page_cands, vset)
    time.sleep(WINDOW)
    snap_b = snapshot(cr3, page_cands, vset)

    kept = {}
    for va in vset:
        a, b = snap_a.get(va), snap_b.get(va)
        if a is None or b is None: continue
        d = abs(b - a)
        if d > 180: d = 360 - d
        if d < STILL_THRESH:
            kept[va] = b

    dropped = len(values) - len(kept)
    print(f"  → {len(kept):,} stable  (dropped {dropped:,})")
    return rebuild_pc(page_cands, set(kept)), kept


def do_move_round(cr3, page_cands, values, rnd):
    vset = set(values)
    countdown(f"Round {rnd} MOVE FREELY — starting in:", 3, "MOVE! Spin mouse around!")
    snap_a = snapshot(cr3, page_cands, vset)   # snapshot at start of movement
    time.sleep(WINDOW)
    snap_b = snapshot(cr3, page_cands, vset)   # snapshot after movement

    kept = {}
    for va in vset:
        a, b = snap_a.get(va), snap_b.get(va)
        if a is None or b is None: continue
        d = abs(b - a)
        if d > 180: d = 360 - d
        if d >= MOVE_THRESH:
            kept[va] = b

    dropped = len(values) - len(kept)
    print(f"  → {len(kept):,} changed  (dropped {dropped:,})")
    return rebuild_pc(page_cands, set(kept)), kept


# ── Live watch ────────────────────────────────────────────────────────────────

def live_watch(cr3, values):
    watch = sorted(values.keys())
    print(f"\n[WATCH] {len(watch)} candidates — move camera to identify. Ctrl+C to stop.\n")

    def _rf32(va):
        raw = vm_mem.read_virt(cr3, va, 4)
        if raw is None: return None
        v, = struct.unpack('<f', raw)
        # clamp: anything outside ±360 is garbage (pointer bytes, not a rotation)
        return v if (math.isfinite(v) and abs(v) <= 360.0) else None

    def _fmt(v):
        return f"{v:+8.2f}" if v is not None else "     ---"

    sep = "─" * 72
    try:
        while True:
            time.sleep(0.25)
            print(sep)
            for va in watch:
                vm4 = _rf32(va - 4)
                v0  = _rf32(va)
                vp4 = _rf32(va + 4)
                vp8 = _rf32(va + 8)
                print(f"  {hex(va):22s}  [-4]={_fmt(vm4)}  [+0]={_fmt(v0)}  [+4]={_fmt(vp4)}  [+8]={_fmt(vp8)}")
    except KeyboardInterrupt:
        pass

    print("\n")
    ans = input("Pitch VA (hex): ").strip()
    if ans:
        try:
            p = int(ans, 16)
            open('/tmp/fortnite_pitch_gpa.txt', 'w').write(hex(p))
            print(f"[*] pitch_va = {hex(p)}")
        except: pass
    ans = input("Yaw VA (hex, or Enter to skip): ").strip()
    if ans:
        try:
            y = int(ans, 16)
            open('/tmp/fortnite_yaw_gpa.txt', 'w').write(hex(y))
            print(f"[*] yaw_va = {hex(y)}")
        except: pass


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    vm_mem.auto_detect()

    cr3 = 0
    try:
        with open('/tmp/fortnite_cr3.txt') as f:
            cr3 = int(f.readline().strip(), 16)
        print(f"[+] CR3={hex(cr3)}", end="  ")
    except: pass

    if not cr3 or probe_heap(cr3) == 0:
        print("stale or missing — scanning…" if cr3 else "no saved CR3 — scanning…")
        cr3 = find_cr3()
        if not cr3: sys.exit("[!] CR3 not found. Is Fortnite running?")
    else:
        print("heap OK")

    print(f"\nSettings: STILL_THRESH={STILL_THRESH}°  MOVE_THRESH={MOVE_THRESH}°  WINDOW={WINDOW}s\n")

    page_cands, values = dirty_scan(cr3)
    if not values: sys.exit("[!] 0 candidates after dirty scan")

    rnd = 1
    while len(values) > 20:
        n_before = len(values)
        if rnd % 2 == 1:
            page_cands, values = do_still_round(cr3, page_cands, values, rnd)
        else:
            page_cands, values = do_move_round(cr3, page_cands, values, rnd)
        print(f"  Total: {len(values):,}\n")
        rnd += 1
        if not values:
            sys.exit("[!] 0 candidates — try again. Tip: make sure you were moving in-game during the dirty scan.")

    print(f"\n[*] {len(values)} survivors:")
    for va in sorted(values):
        print(f"  {hex(va):22s}  = {values[va]:+.2f}°")

    live_watch(cr3, values)


if __name__ == "__main__":
    main()
