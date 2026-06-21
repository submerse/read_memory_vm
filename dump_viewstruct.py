#!/usr/bin/env python3
"""
dump_viewstruct.py — dump memory around the confirmed rotation matrix addresses.

Known addresses (from watch_rotation.py):
  0x7fecdfa9eac4 → row vector (0, sin, cos) — changes with pitch/yaw
  0x7fecdfa9eb34 → same pattern, 0x70 bytes later (another row)
  0x7fecdfa9eb38 → 4 bytes into eb34

We dump 0x400 bytes before and after the base address, looking for:
  - Full 3x3/4x4 rotation matrix (consecutive f32 unit vectors)
  - f64 world-scale position (FVector LWC)
  - f32 FOV float nearby
  - Also identify what object owns this memory (trace back to vtable)
"""

import struct, sys, os, math
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18

# Confirmed addresses from watch_rotation.py
ROT_ADDR1 = 0x7fecdfa9eac4
ROT_ADDR2 = 0x7fecdfa9eb34

def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_mod(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = r8(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None

def valid_f(v):
    return not math.isnan(v) and not math.isinf(v)

def is_unit_vec(x, y, z):
    n = x*x + y*y + z*z
    return 0.95 < n < 1.05 and all(valid_f(v) for v in (x,y,z))

def looks_world_f64(x, y, z):
    return (abs(x) > 100 and abs(y) > 100 and
            abs(x) < 4e5 and abs(y) < 4e5 and
            -5000 < z < 30000 and all(valid_f(v) for v in (x,y,z)))


def annotate_buf(buf, base_va, label):
    print(f"\n{'='*70}")
    print(f"[{label}] base={hex(base_va)}  len={hex(len(buf))}")
    print(f"{'='*70}")

    # Pass 1: find f64 world-scale positions
    print("\n--- f64 world-scale positions (potential camera/pawn position) ---")
    found_pos = False
    for off in range(0, len(buf) - 24, 8):
        try: x, y, z = struct.unpack_from("<3d", buf, off)
        except: continue
        if looks_world_f64(x, y, z):
            print(f"  +{hex(off):<6}  ({x:.2f}, {y:.2f}, {z:.2f})")
            found_pos = True
    if not found_pos:
        print("  (none)")

    # Pass 2: find f32 unit vectors (rotation matrix rows)
    print("\n--- f32 unit vectors (rotation matrix rows) ---")
    found_rot = False
    for off in range(0, len(buf) - 12, 4):
        try: x, y, z = struct.unpack_from("<3f", buf, off)
        except: continue
        if is_unit_vec(x, y, z):
            print(f"  +{hex(off):<6}  ({x:+.4f}, {y:+.4f}, {z:+.4f})  "
                  f"|norm|={math.sqrt(x*x+y*y+z*z):.4f}")
            found_rot = True
    if not found_rot:
        print("  (none)")

    # Pass 3: find f32 FOV candidates
    print("\n--- f32 FOV candidates (50..120) ---")
    found_fov = False
    for off in range(0, len(buf) - 4, 4):
        try: v, = struct.unpack_from("<f", buf, off)
        except: continue
        if 50 < v < 120 and valid_f(v):
            print(f"  +{hex(off):<6}  {v:.2f}°")
            found_fov = True
    if not found_fov:
        print("  (none)")

    # Pass 4: print annotated hex dump around the specific ROT_ADDR offsets
    for target_va in [ROT_ADDR1, ROT_ADDR2]:
        target_off = target_va - base_va
        if 0 <= target_off < len(buf):
            start = max(0, target_off - 0x40)
            end = min(len(buf), target_off + 0x80)
            print(f"\n--- hex dump around {hex(target_va)} (known rot addr) ---")
            for row_off in range(start, end, 16):
                row = buf[row_off:row_off+16]
                va = base_va + row_off
                hex_str = ' '.join(f'{b:02x}' for b in row)
                # Also interpret as f32s
                floats = []
                for fi in range(0, len(row)-3, 4):
                    try: f, = struct.unpack_from("<f", row, fi)
                    except: f = float('nan')
                    floats.append(f"{f:+8.3f}" if valid_f(f) and abs(f) < 1e6 else "     ??? ")
                marker = " <<<" if row_off <= target_off - start < row_off + 16 else ""
                print(f"  {hex(va)}: {hex_str:<48}  [{' '.join(floats)}]{marker}")


def find_owner(cr3, addr, base, size, search_range=0x400):
    """Walk backwards from addr to find the object's vtable."""
    for back in range(0, search_range, 8):
        va = addr - back
        if not is_heap(va): continue
        vt = vtbl_of(cr3, va, base, size)
        if vt is not None:
            return va, vt, back
    return None, None, None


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

    # ── Find object owners ──────────────────────────────────────────────────────
    print("[*] Finding object owners (tracing back to vtable)…")
    for rot_addr, label in [(ROT_ADDR1, "eac4"), (ROT_ADDR2, "eb34")]:
        ova, ovt, dist = find_owner(cr3, rot_addr, base, size)
        if ova:
            print(f"  {label} ({hex(rot_addr)}): object starts at {hex(ova)} "
                  f"(vtbl=+{hex(ovt)})  rot_addr is +{hex(dist)} into object")
        else:
            print(f"  {label} ({hex(rot_addr)}): no vtable found within 0x400 bytes back")

    # ── Dump 0x500 bytes around ROT_ADDR1 ──────────────────────────────────────
    dump_base1 = ROT_ADDR1 - 0x200
    buf1 = vm_mem.read_virt(cr3, dump_base1, 0x600)
    if buf1:
        annotate_buf(buf1, dump_base1, f"around eac4 ({hex(ROT_ADDR1)})")

    # ── Dump 0x200 bytes around ROT_ADDR2 ──────────────────────────────────────
    dump_base2 = ROT_ADDR2 - 0x100
    buf2 = vm_mem.read_virt(cr3, dump_base2, 0x300)
    if buf2:
        annotate_buf(buf2, dump_base2, f"around eb34 ({hex(ROT_ADDR2)})")

    print("\n[done]")


if __name__ == "__main__":
    main()
