#!/usr/bin/env python3
"""
Camera rotation finder — dirty page pre-filter + Cheat Engine style rounds.

1. Hash all 16GB while still (~20s).
2. Move mouse → re-hash → extract candidates ONLY from pages that changed.
   (Limits initial set to ~30-50M instead of 2.4B.)
3. Alternate MOVE / STILL rounds until ≤ 20 candidates.
4. Live watch — you identify pitch/yaw by moving camera, then type the GPAs.

Run: sudo python3 find_cam_dirty_phys.py
"""
import struct, sys, os, math, time, zlib
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

try:
    import numpy as np
except ImportError:
    sys.exit("[!] pip install numpy")

RAM_SIZE     = vm_mem.RAM_SIZE
BELOW        = vm_mem.BELOW_4G_SIZE
PAGE         = 0x1000
CHUNK        = 64 * 1024 * 1024
STILL_THRESH = 0.2
MOVE_THRESH  = 0.5

def fo_to_flat(fo): return fo if fo < BELOW else fo - 0x80000000
def flat_to_gpa(fo): return fo if fo < BELOW else fo + 0x80000000

def read_f32_gpa(gpa):
    flat = gpa if gpa < BELOW else gpa - 0x80000000
    try:
        raw = vm_mem.read_phys(flat, 4)
        if raw:
            v, = struct.unpack('<f', raw)
            return v if math.isfinite(v) else None
    except: pass
    return None

def wrap_delta(a, b):
    with np.errstate(invalid='ignore', over='ignore'):
        d = np.abs(b.astype(np.float64) - a.astype(np.float64))
        return np.where(d > 180.0, 360.0 - d, d)

# ── Batched reads: consecutive pages → single pread ──────────────────────────
def _batched(sorted_fos, max_pages=1024):
    if not sorted_fos: return
    run = [sorted_fos[0]]
    end = fo_to_flat(sorted_fos[0]) + PAGE
    for fo in sorted_fos[1:]:
        f = fo_to_flat(fo)
        if f == end and len(run) < max_pages:
            run.append(fo); end = f + PAGE
        else:
            yield fo_to_flat(run[0]), len(run) * PAGE, run
            run = [fo]; end = f + PAGE
    yield fo_to_flat(run[0]), len(run) * PAGE, run

# ── CRC all pages ─────────────────────────────────────────────────────────────
def crc_all(label=""):
    crcs = {}; fo = 0; t0 = time.time()
    while fo < RAM_SIZE:
        if BELOW <= fo < 0x100000000: fo = 0x100000000; continue
        size = min(CHUNK, RAM_SIZE - fo)
        if fo < BELOW and fo + size > BELOW: size = BELOW - fo
        flat = fo_to_flat(fo)
        try: chunk = vm_mem.read_phys(flat, size)
        except: fo += size; continue
        if chunk:
            for off in range(0, len(chunk) - PAGE + 1, PAGE):
                crcs[fo + off] = zlib.crc32(chunk[off:off + PAGE])
        fo += size
        sys.stdout.write(f"\r  {label}{fo*100//RAM_SIZE}%  {len(crcs):,} pages  {time.time()-t0:.0f}s")
        sys.stdout.flush()
    print()
    return crcs

# ── Store: fo → (uint16_indices, float32_values) ─────────────────────────────
def count(store): return sum(len(v[0]) for v in store.values())

def build_store(dirty_fos):
    store = {}; n = 0
    for flat_start, size, run in _batched(sorted(dirty_fos)):
        try: raw = vm_mem.read_phys(flat_start, size)
        except: continue
        if not raw or len(raw) < size: continue
        for i, fo in enumerate(run):
            page = raw[i*PAGE:(i+1)*PAGE]
            if len(page) < PAGE: continue
            with np.errstate(invalid='ignore'):
                arr = np.frombuffer(page, dtype=np.float32)
                mask = np.isfinite(arr) & (np.abs(arr) <= 180.0)
            if not mask.any(): continue
            idx = np.where(mask)[0].astype(np.uint16)
            store[fo] = (idx, arr[idx].copy()); n += len(idx)
    return store, n

def snapshot(store):
    snaps = {}
    for flat_start, size, run in _batched(sorted(store)):
        try: raw = vm_mem.read_phys(flat_start, size)
        except: continue
        if not raw or len(raw) < size: continue
        for i, fo in enumerate(run):
            if fo not in store: continue
            page = raw[i*PAGE:(i+1)*PAGE]
            if len(page) < PAGE: continue
            idx, _ = store[fo]
            with np.errstate(invalid='ignore'):
                snaps[fo] = np.frombuffer(page, dtype=np.float32)[idx].copy()
    return snaps

def filter_changed(store, before, after):
    out = {}
    for fo, (idx, _) in store.items():
        a, b = before.get(fo), after.get(fo)
        if a is None or b is None: continue
        with np.errstate(invalid='ignore'):
            keep = (wrap_delta(a, b) >= MOVE_THRESH) & np.isfinite(b) & (np.abs(b) <= 180.0)
        if keep.any(): out[fo] = (idx[keep], b[keep].copy())
    return out

def filter_unchanged(store, before, after):
    out = {}
    for fo, (idx, _) in store.items():
        a, b = before.get(fo), after.get(fo)
        if a is None or b is None: continue
        with np.errstate(invalid='ignore'):
            keep = (wrap_delta(a, b) < STILL_THRESH) & np.isfinite(b) & (np.abs(b) <= 180.0)
        if keep.any(): out[fo] = (idx[keep], b[keep].copy())
    return out

def store_to_gpas(store):
    out = {}
    for fo, (idx, vals) in store.items():
        base = flat_to_gpa(fo)
        for i, v in zip(idx, vals): out[base + int(i)*4] = float(v)
    return out

# ═════════════════════════════════════════════════════════════════════════════
print("=== Camera Rotation Finder ===")
print(f"STILL<{STILL_THRESH}°  MOVE>{MOVE_THRESH}°\n")

# Phase 1 — baseline hash
print("Hold STILL, press Enter to hash all 16GB (~20s).")
input("→ ")
crcs1 = crc_all("hash1 ")
print(f"[+] {len(crcs1):,} pages\n")

# Phase 2 — move then hash
print("Move mouse freely, STOP, then press Enter. Stay still while it hashes.")
input("→ ")
crcs2 = crc_all("hash2 ")
dirty = {fo for fo, c in crcs2.items() if crcs1.get(fo) != c}
print(f"\n[+] {len(dirty):,} dirty pages")

# Build store from dirty pages only
print("Building candidate store…")
t0 = time.time()
store, n = build_store(dirty)
print(f"[+] {n:,} candidates across {len(store):,} pages  ({time.time()-t0:.1f}s)\n")
if not store: sys.exit("[!] 0 candidates")

# ── Alternating MOVE / STILL rounds ──────────────────────────────────────────
rnd = 0
while count(store) > 20:
    n_before = count(store)
    snap_before = snapshot(store)

    if rnd % 2 == 0:
        print(f"Round {rnd+1} — MOVE mouse freely, stop, press Enter. Stay still while it reads.")
        input("→ ")
        snap_after = snapshot(store)
        store = filter_changed(store, snap_before, snap_after)
        label = "changed"
    else:
        print(f"Round {rnd+1} — HOLD STILL, press Enter. Stay still while it reads.")
        input("→ ")
        snap_after = snapshot(store)
        store = filter_unchanged(store, snap_before, snap_after)
        label = "unchanged"

    n_after = count(store)
    print(f"  → {n_after:,} {label}  (dropped {n_before - n_after:,})\n")
    rnd += 1
    if not store: sys.exit("[!] 0 candidates — try again")

# ── Live watch ────────────────────────────────────────────────────────────────
gpas = store_to_gpas(store)
watch = sorted(gpas.keys())
print(f"[*] {len(watch)} candidates — move camera to identify, Ctrl+C when done\n")

ctx = [-8, -4, 0, 4, 8, 12]
hdr = f"  {'GPA':22s}" + "".join(f"  {('+'+str(o) if o>=0 else str(o)):>7s}" for o in ctx)
print(hdr)
print("  " + "-"*(len(hdr)-2))
for g in watch: print(f"  {hex(g):22s}")

try:
    while True:
        time.sleep(0.12)
        sys.stdout.write(f"\033[{len(watch)}F")
        for g in watch:
            row = f"  {hex(g):22s}"
            for off in ctx:
                v = read_f32_gpa(g + off)
                row += f"  {(f'{v:+.1f}' if v is not None else 'N/A'):>7s}"
            sys.stdout.write(row + "\n")
        sys.stdout.flush()
except KeyboardInterrupt:
    pass

# ── Save ──────────────────────────────────────────────────────────────────────
print("\n")
ans = input("Pitch GPA (hex): ").strip()
if ans:
    try:
        p = int(ans, 16)
        open('/tmp/fortnite_pitch_gpa.txt','w').write(hex(p))
        print(f"[*] pitch_gpa = {hex(p)}")
    except: print("[!] invalid")

ans = input("Yaw GPA (hex, or Enter to skip): ").strip()
if ans:
    try:
        y = int(ans, 16)
        open('/tmp/fortnite_yaw_gpa.txt','w').write(hex(y))
        print(f"[*] yaw_gpa = {hex(y)}")
    except: print("[!] invalid")
