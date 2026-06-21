#!/usr/bin/env python3
"""
scan_pl.py — three targeted probes:

1. Scan PL (C1) over 0x10000 bytes for large TArrays (Count >= 10, 3+ valid vtables).
   The actors array might be beyond the 0x1000 we scanned before.

2. Scan the object at 0x7fe8a7b70000 (pointed to by 3 ULevelStreaming objects
   at +0xf0 — likely the LoadedLevel/owning UWorld).

3. Also try the 4 elements at UWorld+0x140 in C5 (GWorld=0x7fe8a7bcb9e0),
   following sub-pointers to find actors.

NOTE: C1's "GWorld" and "PL" share the same data (offset 0x330 apart in same block).
The real game UWorld may be elsewhere.
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'
COORD_MIN, COORD_MAX = -600_000.0, 600_000.0

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def vtable_ok(cr3, va, base, mod_size):
    if not is_heap(va): return False
    vt = ru64(cr3, va)
    return vt is not None and base <= vt < base + mod_size

def scan_object(cr3, obj_va, label, base, mod_size, max_bytes=0x10000, min_count=5):
    """Scan up to max_bytes of obj_va for TArrays with min_count valid-vtable elements."""
    print(f"\n{'='*65}")
    print(f"  {label}  @ {hex(obj_va)}")
    print(f"{'='*65}")

    chunk = 0x2000
    total = 0
    found_any = False

    for chunk_start in range(0, max_bytes, chunk):
        raw = vm_mem.read_virt(cr3, obj_va + chunk_start, chunk)
        if raw is None:
            print(f"  [unmapped at +{hex(chunk_start)}]")
            break
        total += len(raw)

        for off in range(0, len(raw) - 16, 8):
            dp  = struct.unpack_from("<Q", raw, off)[0]
            cnt = struct.unpack_from("<i", raw, off + 8)[0]
            mx  = struct.unpack_from("<i", raw, off + 12)[0]

            if not is_heap(dp) or dp & 7: continue
            if not (1 <= cnt <= 100000): continue
            if mx < cnt or mx < 0 or mx > 200000: continue

            # Check 8 elements for valid vtable
            valid, vtbls = 0, set()
            for i in range(min(8, cnt)):
                av = ru64(cr3, dp + i * 8)
                if not is_heap(av): continue
                vt = ru64(cr3, av)
                if vt is not None and base <= vt < base + mod_size:
                    valid += 1
                    vtbls.add(vt)

            if valid < 1: continue

            abs_off = chunk_start + off
            mark = ""
            if valid >= 3 and cnt >= 10 and len(vtbls) >= 2:
                mark = "  ◄◄◄ STRONG"
            elif valid >= 2 and cnt >= 5:
                mark = "  ◄"

            if valid >= 1:
                vt0 = hex(next(iter(vtbls))) if vtbls else "—"
                print(f"  +{hex(abs_off):<8} cnt={cnt:<6} max={mx:<6} valid={valid}/8  "
                      f"vtbls={len(vtbls)}  dp={hex(dp)}{mark}")
                if mark:
                    found_any = True
                    # Show first 5 valid actors for strong candidates
                    positioned = 0
                    for i in range(min(20, cnt)):
                        av = ru64(cr3, dp + i * 8)
                        if not is_heap(av): continue
                        vt = ru64(cr3, av)
                        if not (vt and base <= vt < base + mod_size): continue
                        # Try to find position
                        for rc_off in range(0x128, 0x1d0, 8):
                            rc = ru64(cr3, av + rc_off)
                            if not is_heap(rc): continue
                            if not vtable_ok(cr3, rc, base, mod_size): continue
                            for loc_off in (0x11c, 0x128, 0x130, 0x140):
                                raw2 = vm_mem.read_virt(cr3, rc + loc_off, 12)
                                if raw2 is None: continue
                                try:
                                    fx, fy, fz = struct.unpack_from("<3f", raw2)
                                except Exception:
                                    continue
                                if (COORD_MIN < fx < COORD_MAX and COORD_MIN < fy < COORD_MAX
                                        and -2000 < fz < 60000 and abs(fx)+abs(fy)+abs(fz) > 50):
                                    print(f"      actor[{i:3d}] {hex(av)}  vtbl={hex(vt)}"
                                          f"  pos=({fx:.0f},{fy:.0f},{fz:.0f})")
                                    positioned += 1
                                    break
                            if positioned >= 5: break

    print(f"  [scanned {hex(total)} bytes]")
    return found_any


def probe_obj_arrays(cr3, obj_va, label, base, mod_size):
    """Follow all sub-pointers in obj_va and scan each for actors."""
    print(f"\n--- sub-pointer follow for {label} @ {hex(obj_va)} ---")
    raw = vm_mem.read_virt(cr3, obj_va, 0x300)
    if raw is None:
        print("  [unreadable]"); return

    for off in range(0x28, min(len(raw)-8, 0x2F8), 8):
        ptr = struct.unpack_from("<Q", raw, off)[0]
        if not is_heap(ptr): continue
        if not vtable_ok(cr3, ptr, base, mod_size): continue
        if abs(ptr - obj_va) < 0x5000: continue  # skip same-region ptrs

        vt = ru64(cr3, ptr)
        print(f"  +{hex(off)} → {hex(ptr)}  vtbl={hex(vt) if vt else '?'}")
        scan_object(cr3, ptr, f"  sub@+{hex(off)}", base, mod_size,
                    max_bytes=0x4000, min_count=10)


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

    # ── 1. Large scan of C1's PL ────────────────────────────────────────────────
    gw_c1 = ru64(cr3, base + 0x16b978e8)
    pl_c1 = ru64(cr3, gw_c1 + 0x198) if is_heap(gw_c1) else None
    if is_heap(pl_c1):
        scan_object(cr3, pl_c1, "C1 PersistentLevel (full 16KB scan)", base, size,
                    max_bytes=0x10000, min_count=5)
    else:
        print(f"[-] C1 PL invalid: {hex(pl_c1) if pl_c1 else 'nil'}")

    # ── 2. The object at 0x7fe8a7b70000 (back-ptr from 3 ULevelStreaming) ───────
    obj70000 = 0x7fe8a7b70000
    scan_object(cr3, obj70000, "Object @ 0x7fe8a7b70000 (LS back-ptr)", base, size,
                max_bytes=0x8000, min_count=5)

    # ── 3. C5 GWorld level array sub-pointers ────────────────────────────────────
    gw_c5 = ru64(cr3, base + 0x16c79c18)
    if is_heap(gw_c5):
        r = vm_mem.read_virt(cr3, gw_c5 + 0x140, 16)
        if r:
            dp  = struct.unpack_from("<Q", r, 0)[0]
            cnt = struct.unpack_from("<i", r, 8)[0]
            print(f"\n[*] C5 UWorld+0x140: Count={cnt}  Data={hex(dp) if is_heap(dp) else '?'}")
            if is_heap(dp) and 0 < cnt <= 20:
                for i in range(cnt):
                    lv = ru64(cr3, dp + i * 8)
                    if not is_heap(lv): continue
                    vt = ru64(cr3, lv)
                    print(f"\n  Level[{i}] @ {hex(lv)}  vtbl={hex(vt) if vt else '?'}")
                    probe_obj_arrays(cr3, lv, f"C5Level[{i}]", base, size)
                    scan_object(cr3, lv, f"C5Level[{i}] direct", base, size,
                                max_bytes=0x4000, min_count=5)

    print("\n[done]")


if __name__ == "__main__":
    main()
