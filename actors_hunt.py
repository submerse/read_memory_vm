#!/usr/bin/env python3
"""
actors_hunt.py — Two-path actor search:

Path A: PL+0xcc8 has 11 ULevel objects → walk each for diverse-vtable actor arrays.
Path B: UWorld+0x140 has 2 ULevelStreaming → follow LoadedLevel sub-ptr → actor arrays.

Key insight: a REAL actors array has DIVERSE vtables across elements.
             A TArray<ULevel*> or TArray<USubsystem*> has the SAME vtable everywhere.
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

ULevel_VTABLE  = 0x7ff69cf68260   # confirmed from PL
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

def read_position(cr3, actor_va, base, mod_size):
    """Scan actor for a plausible 3D game position via RootComponent."""
    for rc_off in range(0x100, 0x220, 8):
        rc = ru64(cr3, actor_va + rc_off)
        if not has_vtable(cr3, rc, base, mod_size): continue
        for loc_off in range(0x100, 0x220, 4):
            raw = vm_mem.read_virt(cr3, rc + loc_off, 12)
            if raw is None: continue
            try:
                fx, fy, fz = struct.unpack_from("<3f", raw)
            except Exception:
                continue
            if (COORD_MIN < fx < COORD_MAX and COORD_MIN < fy < COORD_MAX
                    and -2000 < fz < 60000 and abs(fx)+abs(fy)+abs(fz) > 1):
                return f"({fx:.0f},{fy:.0f},{fz:.0f})"
    return None

def find_actor_arrays(cr3, obj_va, label, base, mod_size, scan_bytes=0x2000):
    """
    Scan obj_va for TArrays with DIVERSE vtables (real actor lists).
    Requires >= 2 unique vtables among the first 8 elements.
    Returns True if found anything.
    """
    raw = vm_mem.read_virt(cr3, obj_va, scan_bytes)
    if raw is None:
        return False

    found = False
    for ao in range(0x28, len(raw) - 16, 8):
        dp  = struct.unpack_from("<Q", raw, ao)[0]
        cnt = struct.unpack_from("<i", raw, ao + 8)[0]
        mx  = struct.unpack_from("<i", raw, ao + 12)[0]

        if not is_heap(dp) or dp & 7: continue
        if not (2 <= cnt <= 150000): continue
        if mx < cnt or mx < 0 or mx > 300000: continue

        valid, vtables = 0, set()
        for i in range(min(8, cnt)):
            av = ru64(cr3, dp + i * 8)
            if not is_heap(av): continue
            vt = ru64(cr3, av)
            if vt and base <= vt < base + mod_size:
                valid += 1
                vtables.add(vt)

        if valid < 2: continue
        if len(vtables) < 2: continue   # MUST have diverse vtables

        print(f"\n  {label}  actors@+{hex(ao)}  Count={cnt}  Max={mx}  "
              f"valid={valid}/8  unique_vtbls={len(vtables)}")
        print(f"  DataPtr={hex(dp)}")
        found = True

        # Read actors and positions
        positioned = 0
        for i in range(min(60, cnt)):
            av = ru64(cr3, dp + i * 8)
            if not is_heap(av): continue
            vt = ru64(cr3, av)
            if vt is None or not (base <= vt < base + mod_size): continue
            pos = read_position(cr3, av, base, mod_size)
            if i < 10 or pos:
                pos_str = f"  pos={pos}" if pos else ""
                print(f"    actor[{i:3d}] {hex(av)}  vtbl={hex(vt)}{pos_str}")
            if pos:
                positioned += 1

        print(f"  → {positioned} actors with non-zero position (first 60 scanned)")

    return found


def follow_streaming_level(cr3, ls_va, label, base, mod_size):
    """
    ULevelStreaming → LoadedLevel (ULevel*).
    Scan ls_va for any sub-pointer whose vtable matches ULevel_VTABLE,
    or more generally any heap sub-ptr with valid vtable that has actor arrays.
    """
    raw = vm_mem.read_virt(cr3, ls_va, 0x400)
    if raw is None:
        print(f"  {label}: unreadable"); return

    for off in range(0x28, len(raw) - 8, 8):
        ptr = struct.unpack_from("<Q", raw, off)[0]
        if not is_heap(ptr): continue
        if ptr == ls_va: continue
        # Prefer ULevel-vtable matches; also try any vtable-in-module
        vt = ru64(cr3, ptr)
        if vt is None: continue
        if not (base <= vt < base + mod_size): continue

        print(f"  {label}+{hex(off)} → {hex(ptr)}  vtbl={hex(vt)}")
        find_actor_arrays(cr3, ptr, f"    (sub-obj)", base, mod_size, scan_bytes=0x1000)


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

    # ─── PATH A: PL+0xcc8 contains 11 ULevel objects → walk each ──────────────
    pl = ru64(cr3, gworld + 0x190)
    print(f"[*] PATH A — PL={hex(pl)}")
    print(f"    Walking PL+0xcc8 sub-levels (the 11 ULevel elements)…\n")

    if is_heap(pl):
        r = vm_mem.read_virt(cr3, pl + 0xcc8, 16)
        if r:
            dp  = struct.unpack_from("<Q", r, 0)[0]
            cnt = struct.unpack_from("<i", r, 8)[0]
            print(f"  TArray @ PL+0xcc8: Count={cnt}  Data={hex(dp) if is_heap(dp) else '?'}")
            if is_heap(dp) and 1 <= cnt <= 500:
                for i in range(cnt):
                    sub_lv = ru64(cr3, dp + i * 8)
                    if not is_heap(sub_lv):
                        print(f"\n  sub[{i}]: <invalid>"); continue
                    vt = ru64(cr3, sub_lv)
                    print(f"\n  sub[{i}] @ {hex(sub_lv)}  vtbl={hex(vt) if vt else '?'}")
                    find_actor_arrays(cr3, sub_lv, f"  sub[{i}]", base, size)
            else:
                print("  [!] TArray invalid")

        # Also re-scan PL itself with diversity requirement
        print(f"\n  Direct scan of PL @ {hex(pl)} (diverse vtable filter)…")
        find_actor_arrays(cr3, pl, "  PL direct", base, size, scan_bytes=0x2000)

    # ─── PATH B: ULevelStreaming → LoadedLevel ────────────────────────────────
    print(f"\n[*] PATH B — UWorld+0x140 streaming levels → LoadedLevel…\n")
    r = vm_mem.read_virt(cr3, gworld + 0x140, 16)
    if r:
        dp  = struct.unpack_from("<Q", r, 0)[0]
        cnt = struct.unpack_from("<i", r, 8)[0]
        print(f"  TArray Count={cnt}  Data={hex(dp) if is_heap(dp) else '?'}")
        if is_heap(dp) and 1 <= cnt <= 200:
            for i in range(cnt):
                ls_va = ru64(cr3, dp + i * 8)
                if not is_heap(ls_va):
                    print(f"\n  LS[{i}]: <invalid>"); continue
                vt = ru64(cr3, ls_va)
                print(f"\n  LS[{i}] @ {hex(ls_va)}  vtbl={hex(vt) if vt else '?'}")
                follow_streaming_level(cr3, ls_va, f"  LS[{i}]", base, size)

    print("\n[done]")


if __name__ == "__main__":
    main()
