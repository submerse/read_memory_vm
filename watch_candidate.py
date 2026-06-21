#!/usr/bin/env python3
"""
watch_candidate.py — live monitor a specific rotation candidate address.

Usage:
  sudo python3 watch_candidate.py
  sudo python3 watch_candidate.py 0x7fe99ecb4ef0
  sudo python3 watch_candidate.py 0x7fe99ecb4ef0 0x7fe99ecb4f08   # custom fov addr

Move mouse left/right → yaw should change.
Move mouse up/down   → pitch should change.
"""

import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'

ROT_VA = 0x7fed5f2c0cd4   # best candidate from scan_heap_cam run 2026-06-19
FOV_VA = 0x7fed5f2c0cf8   # fov_rel=+0x24 from ROT_VA (64.2° = vertical FOV ~98° horiz)


def main():
    rot_va = int(sys.argv[1], 0) if len(sys.argv) > 1 else ROT_VA
    fov_va = int(sys.argv[2], 0) if len(sys.argv) > 2 else FOV_VA

    print("[*] Auto-detecting…")
    vm_mem.auto_detect()
    procs = list_processes()
    matches = [p for p in procs if 'Fortnite' in p['name']]
    if not matches:
        sys.exit("[!] No Fortnite process found")
    fort = matches[0]
    mods, cr3 = get_modules(fort['ep_pa'], fort['cr3'])
    if not mods:
        sys.exit("[!] get_modules failed")

    print(f"[+] Watching rot={hex(rot_va)}  fov={hex(fov_va)}")
    print(f"    Move mouse LEFT/RIGHT → yaw should change")
    print(f"    Move mouse UP/DOWN    → pitch should change")
    print(f"    Ctrl+C to stop\n")

    prev_yaw = None
    while True:
        r = vm_mem.read_virt(cr3, rot_va, 12)
        f = vm_mem.read_virt(cr3, fov_va, 4)
        if r and f:
            p, y, ro = struct.unpack('<3f', r)
            fov, = struct.unpack('<f', f)
            dy = abs(y - prev_yaw) if prev_yaw is not None else 0.0
            tag = ' <-- YAW MOVING' if dy > 1.0 else ''
            print(f'  pitch={p:+7.2f}°  yaw={y:+8.3f}°  roll={ro:+6.2f}°  '
                  f'fov={fov:.1f}°  Δyaw={dy:.2f}°{tag}')
            prev_yaw = y
        else:
            print(f'  [read failed at {hex(rot_va)}]')
        time.sleep(0.1)


if __name__ == '__main__':
    main()
