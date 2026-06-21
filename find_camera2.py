#!/usr/bin/env python3
"""
find_camera2.py — find camera/view data by scanning VT_PAWN sub-objects.

Looks for FMinimalViewInfo signature: world-position + FRotator + FOV.
Also identifies local player pawn by taking two position snapshots.

Run during active match with players nearby.
"""

import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
VT_LEVEL    = 0x13708260
VT_LEVEL2   = 0x13709280
LEVEL_TYPES = {VT_LEVEL, VT_LEVEL2}
VT_PAWN     = 0x13544a30

def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def r16(cr3, va):
    return vm_mem.read_virt(cr3, va, 16)

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_mod(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = r8(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None

def valid_f(v):
    return not math.isnan(v) and not math.isinf(v) and abs(v) < 1e9

def looks_world(x, y, z):
    return abs(x) < 4e5 and abs(y) < 4e5 and -5000 < z < 80000 and (abs(x)+abs(y)+abs(z)) > 50

def looks_rot(p, y, r):
    return all(abs(v) <= 360 for v in (p, y, r)) and any(abs(v) > 0.01 for v in (p, y, r))

def looks_fov(v):
    return 1 < v < 170


def collect_pawns(cr3, gworld, base, size):
    found = set()
    seen = set()

    def scan_level(lv_va):
        if lv_va in seen: return []
        seen.add(lv_va)
        subs = []
        for off in range(0x90, 0x2800, 8):
            hdr = r16(cr3, lv_va + off)
            if hdr is None: continue
            dp  = struct.unpack_from("<Q", hdr, 0)[0]
            cnt = struct.unpack_from("<i", hdr, 8)[0]
            mx  = struct.unpack_from("<i", hdr, 12)[0]
            if not is_heap(dp) or in_mod(dp, base, size): continue
            if not (1 <= cnt <= 2000) or mx < cnt or mx > 4000: continue
            first = r8(cr3, dp)
            if not is_heap(first) or in_mod(first, base, size): continue
            if vtbl_of(cr3, first, base, size) is None: continue
            for i in range(min(cnt, 300)):
                av = r8(cr3, dp + i * 8)
                if not is_heap(av) or in_mod(av, base, size): continue
                vt = vtbl_of(cr3, av, base, size)
                if vt == VT_PAWN: found.add(av)
                if vt in LEVEL_TYPES: subs.append(av)
        return subs

    for lv_off in [0x190, 0x198]:
        lv_va = r8(cr3, gworld + lv_off)
        if not is_heap(lv_va): continue
        subs = scan_level(lv_va)
        for sl_va in subs:
            scan_level(sl_va)

    return found


def get_pawn_pos(cr3, av, base, size):
    cv = r8(cr3, av + 0x70)
    if not is_heap(cv) or in_mod(cv, base, size): return None
    vt = vtbl_of(cr3, cv, base, size)
    if vt != 0x13552be0: return None
    r = vm_mem.read_virt(cr3, cv + 0x18, 24)
    if not r: return None
    try: x, y, z = struct.unpack("<3d", r)
    except: return None
    if not all(valid_f(v) for v in (x, y, z)): return None
    return (x, y, z)


def scan_pawn_for_camera(cr3, av, base, size):
    raw = vm_mem.read_virt(cr3, av, 0x600)
    if raw is None: return []

    results = []
    seen = set()

    for poff in range(0x28, min(len(raw)-8, 0x5f0), 8):
        val = struct.unpack_from("<Q", raw, poff)[0]
        if not is_heap(val) or in_mod(val, base, size) or val in seen: continue
        seen.add(val)
        vt = vtbl_of(cr3, val, base, size)

        sub = vm_mem.read_virt(cr3, val, 0x600)
        if sub is None: continue

        # Scan for (f64 world pos) + (f32 rotation) + (f32 fov) nearby
        for soff in range(0, len(sub) - 40, 8):
            try: sx, sy, sz = struct.unpack_from("<3d", sub, soff)
            except: continue
            if not all(valid_f(v) for v in (sx, sy, sz)): continue
            if not looks_world(sx, sy, sz): continue

            for roff in range(max(0, soff-16), min(len(sub)-16, soff+80), 4):
                try: rp, ry, rr = struct.unpack_from("<3f", sub, roff)
                except: continue
                if not looks_rot(rp, ry, rr): continue
                for foff in range(roff+12, min(len(sub)-4, roff+48), 4):
                    try: fov, = struct.unpack_from("<f", sub, foff)
                    except: continue
                    if not looks_fov(fov): continue
                    results.append({
                        'depth': 1, 'actor_off': poff, 'sub_va': val, 'vt': vt,
                        'pos_off': soff, 'rot_off': roff, 'fov_off': foff,
                        'pos': (sx, sy, sz), 'rot': (rp, ry, rr), 'fov': fov,
                    })

        # 2-hop: sub-sub-objects
        for poff2 in range(0x28, min(len(sub)-8, 0x300), 8):
            val2 = struct.unpack_from("<Q", sub, poff2)[0]
            if not is_heap(val2) or in_mod(val2, base, size): continue
            vt2 = vtbl_of(cr3, val2, base, size)
            if vt2 is None: continue
            sub2 = vm_mem.read_virt(cr3, val2, 0x300)
            if sub2 is None: continue
            for soff in range(0, len(sub2)-40, 8):
                try: sx, sy, sz = struct.unpack_from("<3d", sub2, soff)
                except: continue
                if not all(valid_f(v) for v in (sx, sy, sz)): continue
                if not looks_world(sx, sy, sz): continue
                for roff in range(max(0, soff-16), min(len(sub2)-16, soff+80), 4):
                    try: rp, ry, rr = struct.unpack_from("<3f", sub2, roff)
                    except: continue
                    if not looks_rot(rp, ry, rr): continue
                    for foff in range(roff+12, min(len(sub2)-4, roff+48), 4):
                        try: fov, = struct.unpack_from("<f", sub2, foff)
                        except: continue
                        if not looks_fov(fov): continue
                        results.append({
                            'depth': 2, 'actor_off': poff, 'sub_va': val,
                            'sub2_off': poff2, 'sub2_va': val2, 'vt': vt, 'vt2': vt2,
                            'pos_off': soff, 'rot_off': roff, 'fov_off': foff,
                            'pos': (sx, sy, sz), 'rot': (rp, ry, rr), 'fov': fov,
                        })

    return results


def main():
    print("[*] Auto-detecting…")
    vm_mem.auto_detect()
    procs = list_processes()
    matches = [p for p in procs if 'Fortnite' in p['name']]
    if not matches: sys.exit(1)
    if len(matches) == 1:
        fort = matches[0]
    else:
        for i, p in enumerate(matches):
            print(f"  [{i}] PID={p['pid']:6d}  {p['name']}")
        fort = matches[int(input("select: ").strip())]

    mods, cr3 = get_modules(fort['ep_pa'], fort['cr3'])
    if not mods: sys.exit(1)
    main_mod = next((m for m in mods if MODULE_NAME in m['name']), None)
    if not main_mod: sys.exit(1)
    base, size = main_mod['base'], main_mod['size']
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}\n")

    gworld = r8(cr3, base + GWORLD_OFF)
    if not is_heap(gworld): sys.exit("GWorld invalid")
    print(f"[+] GWorld={hex(gworld)}\n")

    print("[*] Waiting for VT_PAWN actors (up to 30s)…")
    pawns = set()
    for attempt in range(60):
        pawns = collect_pawns(cr3, gworld, base, size)
        if pawns:
            print(f"[+] {len(pawns)} VT_PAWN actors found\n")
            break
        time.sleep(0.5)
    else:
        sys.exit("[!] No pawns found. Run in active match with enemies in range.")

    # Identify local player by movement
    print("[*] Two snapshots 1s apart to identify which pawn is YOU…")
    snap1 = {av: get_pawn_pos(cr3, av, base, size) for av in pawns}
    time.sleep(1.0)
    snap2 = {av: get_pawn_pos(cr3, av, base, size) for av in pawns}

    movers = []
    for av in pawns:
        p1, p2 = snap1.get(av), snap2.get(av)
        if not p1 or not p2: continue
        d = math.sqrt(sum((a-b)**2 for a,b in zip(p1,p2)))
        if d > 0.5: movers.append((d, av, p1, p2))

    print(f"\nMoving actors ({len(movers)}):")
    for d, av, p1, p2 in sorted(movers, reverse=True):
        pos_str = f"({p2[0]:.0f},{p2[1]:.0f},{p2[2]:.0f})"
        print(f"  {hex(av)}  {pos_str}  Δ={d:.1f}cm")
    print()

    # Scan all pawns for camera candidates
    print("[*] Scanning pawn sub-objects for FMinimalViewInfo signature…\n")
    for av in list(pawns)[:22]:
        pos = snap2.get(av) or snap1.get(av)
        pos_str = f"({pos[0]:.0f},{pos[1]:.0f},{pos[2]:.0f})" if pos else "(?)"
        candidates = scan_pawn_for_camera(cr3, av, base, size)
        if not candidates:
            print(f"  {hex(av)} {pos_str}: no camera data")
            continue
        print(f"  {hex(av)} {pos_str}: {len(candidates)} candidate(s)")
        for c in candidates[:3]:
            x, y, z = c['pos']
            rp, ry, rr = c['rot']
            if c['depth'] == 2:
                chain = (f"  +{hex(c['actor_off'])}→{hex(c['sub_va'])}"
                         f"(vtbl=+{hex(c['vt']) if c['vt'] else '?'})"
                         f"+{hex(c['sub2_off'])}→{hex(c['sub2_va'])}"
                         f"(vtbl=+{hex(c['vt2'])})")
            else:
                chain = (f"  +{hex(c['actor_off'])}→{hex(c['sub_va'])}"
                         f"(vtbl=+{hex(c['vt']) if c['vt'] else '?'})")
            print(f"    chain:{chain}")
            print(f"    pos=({x:.1f},{y:.1f},{z:.1f})")
            print(f"    rot=pitch={rp:.1f} yaw={ry:.1f} roll={rr:.1f}  fov={c['fov']:.1f}°")
            print(f"    [sub_va+{hex(c['pos_off'])}=pos  +{hex(c['rot_off'])}=rot  +{hex(c['fov_off'])}=fov]")

    print("\n[hint] Your pawn: yaw matches your look direction, pitch is near 0 when walking.")
    print("[done]")


if __name__ == "__main__":
    main()
