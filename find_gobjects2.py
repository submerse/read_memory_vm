#!/usr/bin/env python3
"""
find_gobjects2.py — find GObjects via the binary file on disk + ASLR slide.

Strategy:
  1. Read the PE binary's .data section from disk.
  2. Search for FChunkedFixedUObjectArray's int fields without relying on the
     Objects pointer (which is 0 in the binary before runtime init).
     Specifically, look for:
         [+0x08] or [+0x10]:  MaxElements  (common UE5 values: 0x200000..0x800000)
         [+0x0C] or [+0x14]:  NumElements  (0 in binary; skip)
         [+0x10] or [+0x18]:  MaxChunks    (common: 64, 128, 256)
         [+0x14] or [+0x1C]:  NumChunks    (0 in binary; skip)
     So we just look for [MaxElements i32][anything i32][MaxChunks i32]
     at each 8-byte aligned position.

  3. Compute the live VA of each candidate:
         live_va = module_base + (candidate_file_offset - data_section_file_offset)
                               + data_section_rva

  4. In live memory, validate that the Objects pointer (at live_va+0x00 or +0x08)
     is a heap address and derefs correctly.

  5. ALSO: re-run raw_ptrs.py-style scan on live GWorld with 0x8000 bytes
     to find GameInstance sub-pointer.
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME   = 'FortniteClient-Win64'
BINARY_PATH   = '/home/sub/claude/memory_reader/FortniteClient-Win64-Shipping.exe'
GWORLD_OFF    = 0x16c79c18   # C5

# Known UE5 MaxElements values (all reasonable for Fortnite)
MAXELEMENTS_VALUES = {
    0x200000,   # 2097152
    0x210000,   # 2162688
    0x400000,   # 4194304
    0x800000,   # 8388608
    0x100000,   # 1048576
    0x1000000,  # 16777216
}
MAXCHUNKS_VALUES = {64, 128, 256, 512}

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def has_vtable(cr3, va, base, mod_size):
    if not is_heap(va): return False
    vt = ru64(cr3, va)
    return vt is not None and base <= vt < base + mod_size


# ── Part 1: binary file scan ─────────────────────────────────────────────────

def read_pe_data_section(path):
    """Return (file_offset, rva, data_bytes) for the .data section."""
    with open(path, 'rb') as f:
        dos = f.read(0x40)
        if dos[:2] != b'MZ': raise ValueError("Not a PE file")
        e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        f.seek(e_lfanew)
        pe = f.read(0x300)
        if pe[:4] != b'PE\x00\x00': raise ValueError("PE sig mismatch")
        num_sects    = struct.unpack_from("<H", pe, 6)[0]
        opt_hdr_size = struct.unpack_from("<H", pe, 20)[0]
        sect_off = 24 + opt_hdr_size
        sections = []
        for i in range(num_sects):
            o = sect_off + i * 40
            name     = pe[o:o+8].rstrip(b'\x00').decode('ascii', errors='replace')
            virt_sz  = struct.unpack_from("<I", pe, o + 8)[0]
            rva      = struct.unpack_from("<I", pe, o + 12)[0]
            raw_sz   = struct.unpack_from("<I", pe, o + 16)[0]
            raw_off  = struct.unpack_from("<I", pe, o + 20)[0]
            sections.append((name, rva, raw_off, min(virt_sz, raw_sz)))

        # We want .data section
        for name, rva, raw_off, size in sections:
            if name in ('.data', 'DATA'):
                f.seek(raw_off)
                data = f.read(size)
                return raw_off, rva, data

        raise ValueError(".data section not found")


def scan_binary_for_gobjects(binary_path):
    """
    Scan the binary's .data section for FChunkedFixedUObjectArray candidates.
    We look for [max_elem][*][max_chunks] patterns at 8-byte aligned offsets.
    Returns list of (file_offset, rva_offset, max_elem, max_chunks, layout).
    """
    print(f"[*] Reading binary .data section from {binary_path}…")
    try:
        file_off, rva_base, data = read_pe_data_section(binary_path)
    except Exception as e:
        print(f"  [-] Failed: {e}"); return []

    print(f"    .data: file_off={hex(file_off)}  RVA={hex(rva_base)}  size={hex(len(data))}")
    candidates = []

    for off in range(0, len(data) - 0x20, 8):
        # Layout A: Objects[+0], MaxElements[+8], NumElements[+C], MaxChunks[+10], NumChunks[+14]
        max_elem_a   = struct.unpack_from("<i", data, off + 0x08)[0]
        max_chunks_a = struct.unpack_from("<i", data, off + 0x10)[0]
        if max_elem_a in MAXELEMENTS_VALUES and max_chunks_a in MAXCHUNKS_VALUES:
            candidates.append((file_off + off, rva_base + off, max_elem_a, max_chunks_a, 'A'))

        # Layout B: Objects[+0], Prealloc[+8], MaxElements[+10], NumElements[+14], MaxChunks[+18]
        max_elem_b   = struct.unpack_from("<i", data, off + 0x10)[0]
        max_chunks_b = struct.unpack_from("<i", data, off + 0x18)[0]
        if max_elem_b in MAXELEMENTS_VALUES and max_chunks_b in MAXCHUNKS_VALUES:
            candidates.append((file_off + off, rva_base + off, max_elem_b, max_chunks_b, 'B'))

    print(f"    Binary scan: {len(candidates)} candidates")
    return candidates


# ── Part 2: validate candidates in live memory ────────────────────────────────

def validate_candidate(cr3, base, mod_size, rva_off, max_elem, max_chunks, layout):
    live_va = base + rva_off
    # For layout A: Objects at live_va+0
    # For layout B: Objects at live_va+0, Prealloc at +8, MaxElements at +10
    obj_off = 0x00
    r = vm_mem.read_virt(cr3, live_va, 0x28)
    if r is None: return None

    objects_ptr = struct.unpack_from("<Q", r, obj_off)[0]
    if not is_heap(objects_ptr): return None

    # Check chunk[0] is a heap ptr
    chunk0 = ru64(cr3, objects_ptr)
    if not is_heap(chunk0): return None

    # Read first 3 entries from chunk[0]
    valid_objs = 0
    for i in range(10):
        obj = ru64(cr3, chunk0 + i * 0x18)
        if obj is None or obj == 0: continue
        if not is_heap(obj): continue
        vt = ru64(cr3, obj)
        if vt and base <= vt < base + mod_size:
            valid_objs += 1

    if valid_objs < 2: return None

    # Read live NumElements and NumChunks
    if layout == 'A':
        num_elem   = struct.unpack_from("<i", r, 0x0C)[0]
        num_chunks = struct.unpack_from("<i", r, 0x14)[0]
    else:
        num_elem   = struct.unpack_from("<i", r, 0x14)[0]
        num_chunks = struct.unpack_from("<i", r, 0x1C)[0]

    if not (1_000 <= num_elem <= max_elem): return None
    if not (1 <= num_chunks <= max_chunks): return None

    return objects_ptr, num_elem, num_chunks


# ── Part 3: GWorld raw pointer scan (extended to 0x8000) ─────────────────────

def scan_gworld_extended(cr3, gworld, base, mod_size):
    print(f"\n[*] Extended GWorld scan ({hex(gworld)}, 0x8000 bytes)…")
    raw = vm_mem.read_virt(cr3, gworld, 0x8000)
    if raw is None:
        print("  [-] Cannot read 0x8000 bytes — trying 0x4000")
        raw = vm_mem.read_virt(cr3, gworld, 0x4000)
    if raw is None:
        print("  [-] Unreadable"); return

    print(f"  Read {len(raw)} bytes\n")
    print(f"  {'Offset':<10} {'→ Address':<20} {'vtbl offset'}")
    print(f"  {'─'*55}")

    seen = set()
    for off in range(0x28, len(raw) - 8, 8):
        val = struct.unpack_from("<Q", raw, off)[0]
        if not is_heap(val): continue
        if val in seen: continue
        vt = ru64(cr3, val)
        if vt is None or not (base <= vt < base + mod_size): continue
        seen.add(val)

        vtbl_off = vt - base
        heap_tag = "" if (val < base or val >= base + mod_size) else "  [MODULE]"
        print(f"  +{hex(off):<9} {hex(val):<20} vtbl=+{hex(vtbl_off)}{heap_tag}")

        # If it's a heap (non-module) object, check for TArrays inside it
        if val < base or val >= base + mod_size:
            sub = vm_mem.read_virt(cr3, val, 0x200)
            if sub:
                for so in range(0x28, len(sub) - 16, 8):
                    dp  = struct.unpack_from("<Q", sub, so)[0]
                    cnt = struct.unpack_from("<i", sub, so + 8)[0]
                    mx  = struct.unpack_from("<i", sub, so + 12)[0]
                    if not is_heap(dp) or not (2 <= cnt <= 200) or mx < cnt: continue
                    valid = 0
                    for i in range(min(4, cnt)):
                        av = ru64(cr3, dp + i * 8)
                        if has_vtable(cr3, av, base, mod_size): valid += 1
                    if valid >= 2:
                        print(f"      sub+{hex(so)}: Count={cnt} Max={mx} valid={valid}/4  ← TArray")


# ── main ──────────────────────────────────────────────────────────────────────

def main():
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

    # ── binary scan ──────────────────────────────────────────────────────────
    print("=" * 60)
    print("  PART 1: Binary file scan + live validation")
    print("=" * 60)
    candidates = scan_binary_for_gobjects(BINARY_PATH)

    found = False
    for file_off, rva_off, max_elem, max_chunks, layout in candidates:
        result = validate_candidate(cr3, base, size, rva_off, max_elem, max_chunks, layout)
        if result:
            objects_ptr, num_elem, num_chunks = result
            live_va = base + rva_off
            print(f"\n  [GObjects FOUND] live_va={hex(live_va)}  module_offset=+{hex(rva_off)}")
            print(f"    layout={layout}  MaxElements={max_elem}  MaxChunks={max_chunks}")
            print(f"    NumElements={num_elem}  NumChunks={num_chunks}")
            print(f"    Objects={hex(objects_ptr)}")
            found = True
            break   # stop at first confirmed match

    if not found:
        print(f"\n  [-] No confirmed GObjects found ({len(candidates)} binary candidates, none validated live).")
        if candidates:
            print(f"  First 5 binary candidates (file_off, rva_off, MaxElem, MaxChunks, layout):")
            for c in candidates[:5]:
                print(f"    file={hex(c[0])}  rva=+{hex(c[1])}  MaxElem={c[2]}  MaxChunks={c[3]}  layout={c[4]}")

    # ── extended GWorld scan ─────────────────────────────────────────────────
    print(f"\n{'='*60}")
    print("  PART 2: Extended GWorld sub-object scan (0x8000 bytes)")
    print("=" * 60)
    gworld = ru64(cr3, base + GWORLD_OFF)
    if is_heap(gworld):
        print(f"  GWorld = {hex(gworld)}")
        scan_gworld_extended(cr3, gworld, base, size)
    else:
        print("  [-] GWorld invalid")

    print("\n[done]")


if __name__ == "__main__":
    main()
