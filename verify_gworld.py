#!/usr/bin/env python3
"""
verify_gworld.py — follow GWorld→PL→Actors chain for top candidates,
retry on failure, and probe actor positions to confirm the real game world.
"""

import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'

# (global_offset_from_base, pl_offset_in_uworld, actors_offset_in_ulevel, label)
CANDIDATES = [
    (0x16b978e8, 0x198, 0xf0,  "C1: Count=120  PL@UWorld+0x198  Actors@PL+0xf0"),
    (0x16aa2320, 0x148, 0x98,  "C2: Count=37   PL@UWorld+0x148  Actors@PL+0x98"),
    (0x16aaf070, 0x138, 0x1a0, "C3: Count=44   PL@UWorld+0x138  Actors@PL+0x1a0"),
    (0x16bc0b88, 0x108, 0x98,  "C4: Count=37B  PL@UWorld+0x108  Actors@PL+0x98"),
    (0x16c79c18, 0x190, 0xc8,  "C5: Count=6    PL@UWorld+0x190  Actors@PL+0xc8  (actors confirmed)"),
]

# Range check: Fortnite map coords roughly ±300000 UE units, altitude 0–50000
COORD_MIN = -500_000.0
COORD_MAX =  500_000.0

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def ri32(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<i", r)[0] if r else None

def rf32(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<f", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def check_candidate(cr3, base, size, off, pl_off, actors_off, label, retries=3):
    print(f"\n{'='*60}")
    print(f"  {label}")
    print(f"  global VA: {hex(base + off)}")

    for attempt in range(retries):
        gw = ru64(cr3, base + off)
        if not is_heap(gw):
            print(f"  [x] GWorld ptr invalid: {hex(gw) if gw is not None else 'unreadable'}")
            time.sleep(0.5); continue

        pl = ru64(cr3, gw + pl_off)
        if not is_heap(pl):
            print(f"  [x] PL ptr invalid at GWorld+{hex(pl_off)}: {hex(pl) if pl is not None else 'unreadable'}")
            time.sleep(0.5); continue

        raw = vm_mem.read_virt(cr3, pl + actors_off, 16)
        if raw is None:
            print(f"  [x] Actors TArray not readable at PL+{hex(actors_off)}")
            time.sleep(0.5); continue

        data_ptr  = struct.unpack_from("<Q", raw, 0)[0]
        count     = struct.unpack_from("<i", raw, 8)[0]
        maxv      = struct.unpack_from("<i", raw, 12)[0]

        if not is_heap(data_ptr) or count <= 0 or count > 50000 or maxv < count:
            print(f"  [x] TArray invalid: Data={hex(data_ptr) if data_ptr else 0}  Count={count}  Max={maxv}")
            time.sleep(0.5); continue

        print(f"  GWorld={hex(gw)}  PL={hex(pl)}")
        print(f"  Actors TArray: Data={hex(data_ptr)}  Count={count}  Max={maxv}")

        # Read first 20 actor pointers
        good, bad, null = 0, 0, 0
        printed = 0
        for i in range(min(20, count)):
            av = ru64(cr3, data_ptr + i * 8)
            if av is None:
                if printed < 5: print(f"    actor[{i:2d}] = <page fault>")
                bad += 1; printed += 1; continue
            if av == 0:
                null += 1; continue
            if not is_heap(av):
                if printed < 5: print(f"    actor[{i:2d}] = {hex(av)}  (out of range)")
                bad += 1; printed += 1; continue

            # Vtable check
            vt = ru64(cr3, av)
            in_mod = vt is not None and base <= vt < base + size
            vtag = f"vtbl={hex(vt)}" if in_mod else f"vtbl=??? ({hex(vt) if vt else 'nil'})"

            # Try to sniff position from actor — scan offsets typical for RootComponent→RelativeLocation
            # In UE5: AActor::RootComponent usually +0x130-0x180; USceneComponent::RelativeLocation ~+0x11C
            pos_str = ""
            if in_mod:
                for rc_off in (0x130, 0x138, 0x140, 0x148, 0x150, 0x158, 0x160, 0x168):
                    rc = ru64(cr3, av + rc_off)
                    if not is_heap(rc): continue
                    for loc_off in (0x11C, 0x128, 0x130, 0x140, 0x148):
                        raw_f = vm_mem.read_virt(cr3, rc + loc_off, 12)
                        if raw_f is None: continue
                        fx, fy, fz = struct.unpack_from("<3f", raw_f)
                        if (COORD_MIN < fx < COORD_MAX and COORD_MIN < fy < COORD_MAX
                                and -1000 < fz < 50000):
                            pos_str = f"  pos=({fx:.0f},{fy:.0f},{fz:.0f}) @ RootComp+{hex(loc_off)}"
                            break
                    if pos_str: break

            if printed < 15 or pos_str:
                print(f"    actor[{i:2d}] = {hex(av)}  {vtag}{pos_str}")
            good += 1; printed += 1

        print(f"  Summary: {good} valid vtable, {null} null, {bad} bad/unreadable  (first 20 of {count})")
        return  # success — no retry needed

    print(f"  [FAIL] All {retries} attempts failed")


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
        print("[-] CR3 not resolved — enter a match and retry"); sys.exit(1)
    cr3 = real_cr3

    main_mod = next((m for m in mods if MODULE_NAME in m['name']), None)
    if not main_mod:
        print("[-] Main module not found"); sys.exit(1)

    base = main_mod['base']
    size = main_mod['size']
    print(f"[+] Module base={hex(base)}  size={hex(size)}  CR3={hex(cr3)}")

    for off, pl_off, actors_off, label in CANDIDATES:
        check_candidate(cr3, base, size, off, pl_off, actors_off, label)

    print("\n[done]")


if __name__ == "__main__":
    main()
