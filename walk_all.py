#!/usr/bin/env python3
"""
walk_all.py — Walk UWorld's known pointer fields and find actor arrays.

Confirmed layout:
  UWorld+0x140  TArray<ULevel*>  Count=4    ← streaming levels
  UWorld+0x190  ULevel*          PL         ← 6 framework actors at +0xc8
  UWorld+0x198  ULevel*          secondary  ← unknown

For each ULevel: scan for TArray<AActor*> and print actor names via FName.
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

COORD_MIN, COORD_MAX = -600_000.0, 600_000.0

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def ri32(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<i", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def has_vtable(cr3, va, base, mod_size):
    if not is_heap(va): return False
    vt = ru64(cr3, va)
    return vt is not None and base <= vt < base + mod_size

def read_fname(cr3, obj_va):
    """Read FName at UObject+0x18 (ComparisonIndex u32 + Number u32).
    Returns the raw index pair since we can't look up the name table easily."""
    r = vm_mem.read_virt(cr3, obj_va + 0x18, 8)
    if r is None: return "?"
    idx = struct.unpack_from("<I", r, 0)[0]
    num = struct.unpack_from("<I", r, 4)[0]
    return f"FName({idx},{num})"

def read_uobject_class(cr3, obj_va, base, mod_size):
    """UObject+0x10 = UClass* ClassPrivate. Return offset into module or None."""
    cls = ru64(cr3, obj_va + 0x10)
    if cls is None or not is_heap(cls): return None
    vt = ru64(cr3, cls)
    if vt is None or not (base <= vt < base + mod_size): return None
    return hex(vt)

def scan_for_float3(cr3, va, max_scan=0x400):
    """Try to find an (x,y,z) float triple that looks like a game position."""
    raw = vm_mem.read_virt(cr3, va, max_scan)
    if raw is None: return None
    for off in range(0, len(raw) - 12, 4):
        try:
            fx, fy, fz = struct.unpack_from("<3f", raw, off)
        except Exception:
            continue
        if (COORD_MIN < fx < COORD_MAX and COORD_MIN < fy < COORD_MAX
                and -2000 < fz < 60000 and abs(fx)+abs(fy)+abs(fz) > 10):
            return f"({fx:.0f},{fy:.0f},{fz:.0f})"
    return None

def read_actor_info(cr3, actor_va, base, mod_size):
    """Try to read something useful about an actor."""
    vt = ru64(cr3, actor_va)
    vtag = hex(vt) if vt and base <= vt < base + mod_size else "???"
    pos = None

    # Try RootComponent → RelativeLocation
    for rc_off in range(0x128, 0x200, 8):
        rc = ru64(cr3, actor_va + rc_off)
        if not has_vtable(cr3, rc, base, mod_size): continue
        for loc_off in range(0x110, 0x200, 4):
            raw = vm_mem.read_virt(cr3, rc + loc_off, 12)
            if raw is None: continue
            try:
                fx, fy, fz = struct.unpack_from("<3f", raw)
            except Exception:
                continue
            if (COORD_MIN < fx < COORD_MAX and COORD_MIN < fy < COORD_MAX
                    and -2000 < fz < 60000 and abs(fx)+abs(fy)+abs(fz) > 1):
                pos = f"({fx:.0f},{fy:.0f},{fz:.0f})"
                break
        if pos: break

    return vtag, pos


def dump_level(cr3, level_va, label, base, mod_size, max_scan=0x1000):
    """Scan a ULevel for its Actors TArray and dump actors."""
    print(f"\n  {'─'*60}")
    print(f"  Level {label}  @ {hex(level_va)}")
    vt = ru64(cr3, level_va)
    if vt: print(f"  vtbl = {hex(vt)}")

    raw = vm_mem.read_virt(cr3, level_va, max_scan)
    if raw is None:
        print(f"  [!] Cannot read ULevel"); return

    best = None
    for ao in range(0x28, len(raw) - 16, 8):
        dp  = struct.unpack_from("<Q", raw, ao)[0]
        cnt = struct.unpack_from("<i", raw, ao + 8)[0]
        mx  = struct.unpack_from("<i", raw, ao + 12)[0]

        if not is_heap(dp) or dp & 7: continue
        if not (1 <= cnt <= 100000): continue
        if mx < cnt or mx < 0 or mx > 200000: continue

        valid = 0
        for i in range(min(8, cnt)):
            av = ru64(cr3, dp + i * 8)
            if has_vtable(cr3, av, base, mod_size): valid += 1
        if valid < 2: continue

        score = valid * 10 + (1 if cnt >= 5 else 0)
        if best is None or score > best[4]:
            best = (ao, dp, cnt, mx, score, valid)

    if best is None:
        print(f"  [!] No actor array found")
        return

    ao, dp, cnt, mx, score, valid = best
    print(f"  Actors TArray @ +{hex(ao)}: Count={cnt}  Max={mx}  valid={valid}/8")
    print(f"  Data ptr = {hex(dp)}")

    positioned = 0
    for i in range(min(50, cnt)):
        av = ru64(cr3, dp + i * 8)
        if not is_heap(av): continue
        vtag, pos = read_actor_info(cr3, av, base, mod_size)
        if vtag == "???": continue

        pos_str = f"  pos={pos}" if pos else ""
        if pos: positioned += 1
        if i < 20 or pos:
            print(f"    actor[{i:3d}] {hex(av)}  vtbl={vtag}{pos_str}")

    print(f"  → {positioned} actors with position (first 50 scanned)")


def main():
    print("[*] Auto-detecting QEMU…")
    vm_mem.auto_detect()

    print("[*] Finding FortniteClient…")
    procs = list_processes()
    matches = [p for p in procs if 'Fortnite' in p['name']]
    if not matches:
        print("[-] No Fortnite process"); sys.exit(1)
    if len(matches) == 1:
        fort = matches[0]
    else:
        for i, p in enumerate(matches):
            print(f"  [{i}] PID={p['pid']:6d}  {p['name']}")
        idx = input("select: ").strip()
        fort = matches[int(idx)]

    mods, real_cr3 = get_modules(fort['ep_pa'], fort['cr3'])
    if not mods:
        print("[-] CR3 not resolved"); sys.exit(1)
    cr3 = real_cr3

    main_mod = next((m for m in mods if MODULE_NAME in m['name']), None)
    if not main_mod:
        print("[-] Main module not found"); sys.exit(1)

    base = main_mod['base']
    size = main_mod['size']
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}")

    gworld = ru64(cr3, base + GWORLD_OFF)
    if not is_heap(gworld):
        print(f"[-] GWorld invalid"); sys.exit(1)
    print(f"[+] GWorld = {hex(gworld)}\n")

    # ── 1. Walk UWorld+0x140 TArray (streaming levels) ────────────────────────
    r = vm_mem.read_virt(cr3, gworld + 0x140, 16)
    if r:
        dp  = struct.unpack_from("<Q", r, 0)[0]
        cnt = struct.unpack_from("<i", r, 8)[0]
        print(f"[*] UWorld+0x140 TArray: Count={cnt}  Data={hex(dp) if is_heap(dp) else '?'}")
        if is_heap(dp) and 1 <= cnt <= 200:
            print(f"[*] Walking {cnt} streaming levels…")
            for i in range(cnt):
                lv = ru64(cr3, dp + i * 8)
                if not is_heap(lv):
                    print(f"\n  Level[{i}]: <invalid>"); continue
                dump_level(cr3, lv, f"[{i}]", base, size)
        else:
            print(f"  [!] TArray invalid or out of range")

    # ── 2. PersistentLevel @ UWorld+0x190 ────────────────────────────────────
    pl = ru64(cr3, gworld + 0x190)
    print(f"\n[*] UWorld+0x190 (PersistentLevel) = {hex(pl) if pl else 'nil'}")
    if is_heap(pl):
        dump_level(cr3, pl, "PL@+0x190", base, size)

    # ── 3. Secondary ULevel @ UWorld+0x198 ───────────────────────────────────
    lv2 = ru64(cr3, gworld + 0x198)
    print(f"\n[*] UWorld+0x198 (secondary level?) = {hex(lv2) if lv2 else 'nil'}")
    if is_heap(lv2) and lv2 != pl:
        dump_level(cr3, lv2, "L2@+0x198", base, size)

    print("\n[done]")


if __name__ == "__main__":
    main()
