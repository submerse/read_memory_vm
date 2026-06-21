#!/usr/bin/env python3
"""
find_cam_chain.py — given a confirmed camera rotation VA, find the stable
GWorld pointer chain that leads to it.

Run this DURING a match right after scan_heap_cam.py Phase 5 confirms an address.
Pass the confirmed address as argument.

Usage:
  sudo python3 find_cam_chain.py 0x7fed5f2c0cd4
  sudo python3 find_cam_chain.py 0x7fed5f2c0cd4 --radius 0x8000

It does a BFS from GWorld through up to 4 hops of heap pointers, checking
whether any pointer lands within --radius bytes of the target address.
Reports every chain found, shortest first.
"""

import struct, sys, os, math, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
MAX_DEPTH   = 4       # hops from GWorld
MAX_OBJECTS = 40000   # BFS node cap to avoid runaway
SCAN_SIZE   = 0x1000  # bytes to scan per object for outgoing pointers
RADIUS      = 0x8000  # how close a pointer must be to the target


def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_mod(v, base, size):
    return base <= v < base + size


def bfs(cr3, gworld, target_va, base, size, radius, max_depth, max_objects):
    """
    BFS from gworld. Each node is (va, path_string, depth).
    Returns list of (path, pointer_va, pointed_to_va) for pointers near target_va.
    """
    found = []
    visited = set()
    queue = [(gworld, "GWorld", 0)]
    processed = 0

    while queue and processed < max_objects:
        va, path, depth = queue.pop(0)
        if va in visited:
            continue
        visited.add(va)
        processed += 1

        if processed % 1000 == 0:
            print(f"  [{processed}/{max_objects}] BFS queue={len(queue)} depth≤{depth} "
                  f"found={len(found)}", end='\r')

        raw = vm_mem.read_virt(cr3, va, SCAN_SIZE)
        if raw is None:
            continue

        for off in range(0, len(raw) - 8, 8):
            try:
                ptr = struct.unpack_from("<Q", raw, off)[0]
            except Exception:
                continue

            if not is_heap(ptr):
                continue
            if in_mod(ptr, base, size):
                continue

            # Check proximity to target
            if abs(ptr - target_va) <= radius:
                chain = f"{path}+{hex(off)}"
                found.append((chain, va + off, ptr))
                print(f"\n  HIT: {chain} → {hex(ptr)}  "
                      f"(target_va={hex(target_va)}, offset={hex(ptr - target_va):+})")

            # Enqueue for further traversal
            if depth < max_depth and ptr not in visited:
                queue.append((ptr, f"{path}+{hex(off)}", depth + 1))

    print(f"\n  BFS done: {processed} objects visited, {len(found)} hits")
    return found


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: sudo python3 find_cam_chain.py <rot_va_hex> [--radius <hex>]")

    target_va = int(sys.argv[1], 0)
    radius = RADIUS
    override_gworld = None
    override_base   = None

    argv = sys.argv[2:]
    i = 0
    while i < len(argv):
        if argv[i] == "--radius" and i + 1 < len(argv):
            radius = int(argv[i+1], 0); i += 2
        elif argv[i] == "--gworld" and i + 1 < len(argv):
            override_gworld = int(argv[i+1], 0); i += 2
        elif argv[i] == "--base" and i + 1 < len(argv):
            override_base = int(argv[i+1], 0); i += 2
        else:
            i += 1

    print("[*] Auto-detecting…")
    vm_mem.auto_detect()
    procs = list_processes()
    matches = [p for p in procs if 'Fortnite' in p['name']]
    if not matches:
        sys.exit("[!] No Fortnite process found")
    fort = matches[0]

    base, size = 0, 0
    cr3 = fort['cr3']  # fallback

    if override_base:
        base = override_base
        size = 0x10000000  # assume 256MB module
        mods, cr3 = get_modules(fort['ep_pa'], fort['cr3'])
        if mods: cr3 = cr3  # use cr3 from get_modules if available
    else:
        mods, cr3 = get_modules(fort['ep_pa'], fort['cr3'])
        if mods:
            main_mod = next((m for m in mods if MODULE_NAME in m['name']), None)
            if main_mod:
                base, size = main_mod['base'], main_mod['size']
                print(f"[+] Module: base={hex(base)}  size={hex(size)}")
            else:
                print("[!] Module not found in LDR — in_mod filter disabled")
        else:
            print("[!] get_modules failed — in_mod filter disabled")

    if override_gworld:
        gworld = override_gworld
        print(f"[+] Using override GWorld={hex(gworld)}")
    else:
        if not base:
            sys.exit("[!] Cannot determine GWorld: no module base. Pass --gworld <addr> or --base <addr>")
        gworld = r8(cr3, base + GWORLD_OFF)
        if not is_heap(gworld):
            sys.exit(f"[!] GWorld read failed at {hex(base + GWORLD_OFF)}. Pass --gworld <addr> directly.")

    print(f"[+] CR3={hex(cr3)}  GWorld={hex(gworld)}")
    print(f"[+] Target: {hex(target_va)}  radius=±{hex(radius)}")
    print(f"[+] BFS: max_depth={MAX_DEPTH}  max_objects={MAX_OBJECTS}\n")

    # Verify target is currently readable
    test = vm_mem.read_virt(cr3, target_va, 12)
    if test:
        p, y, r = struct.unpack("<3f", test)
        print(f"[+] Target is readable: pitch={p:+.2f}° yaw={y:+.2f}° roll={r:+.2f}°\n")
    else:
        print("[!] WARNING: target address is NOT readable right now.")
        print("    Results may still be useful if the chain is stable.\n")

    t0 = time.time()
    found = bfs(cr3, gworld, target_va, base, size, radius, MAX_DEPTH, MAX_OBJECTS)
    elapsed = time.time() - t0

    print(f"\n[+] Elapsed: {elapsed:.1f}s\n")

    if not found:
        print("[!] No chains found within BFS limits.")
        print("    Try: --radius 0x20000  or increase MAX_DEPTH / MAX_OBJECTS in script")
        return

    print(f"[+] {len(found)} chain(s) found:\n")
    # Sort by chain depth (number of '+' hops)
    found.sort(key=lambda x: x[0].count('+'))
    for chain, ptr_va, pointed_to in found:
        offset = pointed_to - target_va
        print(f"  {chain}")
        print(f"    pointer_va={hex(ptr_va)}  points_to={hex(pointed_to)}  "
              f"offset_to_target={hex(offset):+}")
        print()

    # Best chain: fewest hops
    best = found[0]
    print(f"[best] {best[0]}  →  target+{hex(best[2] - target_va)}")


if __name__ == "__main__":
    main()
