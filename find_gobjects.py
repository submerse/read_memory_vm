#!/usr/bin/env python3
"""
find_gobjects.py — fast, safe scan for FUObjectArray (GObjects).

Only scans .data (the r/w data section) — skips .text/.rdata entirely.
Uses buffered in-memory scan: checks candidates from already-read buffer bytes,
only does live page-walk reads on the handful of matches that pass filters.

FChunkedFixedUObjectArray layout (+0x00 from scan start):
  [+0x00]  Objects      ptr  (heap, FUObjectItem** chunk array)
  [+0x08]  MaxElements  i32  (100K–20M)
  [+0x0C]  NumElements  i32  (10K–MaxElements)
  [+0x10]  MaxChunks    i32  (64–4096)
  [+0x14]  NumChunks    i32  (1–MaxChunks)

FUObjectArray has a prefix before ObjObjects:
  [+0x00]  ObjFirstGCIndex          i32
  [+0x04]  ObjLastNonGCIndex        i32
  [+0x08]  MaxObjectsNotConsidered  i32
  [+0x0C]  OpenForDispose           bool/pad
  [+0x10]  ObjObjects  FChunkedFixedUObjectArray  ← scan starts here
So we try both prefix=0x00 and prefix=0x10.

Also raw-dumps C1's 120 'bad' actors to identify encoding format.
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME   = 'FortniteClient-Win64'
GWORLD_C1_OFF = 0x16b978e8
PL_OFF_C1     = 0x198
ACTORS_OFF_C1 = 0xf0

def ru64(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff


def pe_sections(cr3, base):
    dos = vm_mem.read_virt(cr3, base, 0x40)
    if not dos or dos[:2] != b'MZ': return []
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    pe = vm_mem.read_virt(cr3, base + e_lfanew, 0x300)
    if not pe or pe[0:4] != b'PE\x00\x00': return []
    num_sects    = struct.unpack_from("<H", pe, 6)[0]
    opt_hdr_size = struct.unpack_from("<H", pe, 20)[0]
    sect_off     = 24 + opt_hdr_size
    sections = []
    for i in range(num_sects):
        o    = sect_off + i * 40
        name = pe[o:o+8].rstrip(b'\x00').decode('ascii', errors='replace')
        va   = struct.unpack_from("<I", pe, o + 12)[0]
        vsz  = struct.unpack_from("<I", pe, o + 16)[0]
        sections.append((name, base + va, vsz))
    return sections


def _check_buf(buf, off):
    """
    Try two FChunkedFixedUObjectArray layouts at buffer offset `off`.

    Layout A (older UE5, no PreAllocatedObjects):
      +0x00  Objects       ptr
      +0x08  MaxElements   i32
      +0x0C  NumElements   i32
      +0x10  MaxChunks     i32
      +0x14  NumChunks     i32

    Layout B (UE5.2+, with PreAllocatedObjects):
      +0x00  Objects            ptr
      +0x08  PreAllocatedObjects ptr (null or heap)
      +0x10  MaxElements        i32
      +0x14  NumElements        i32
      +0x18  MaxChunks          i32
      +0x1C  NumChunks          i32

    Returns (objects_ptr, max_elem, num_elem, max_chunks, num_chunks, layout) or None.
    Does NOT do any live reads.
    """
    # Layout A
    if off + 0x18 <= len(buf):
        objects_ptr = struct.unpack_from("<Q", buf, off)[0]
        max_elem    = struct.unpack_from("<i", buf, off + 0x08)[0]
        num_elem    = struct.unpack_from("<i", buf, off + 0x0C)[0]
        max_chunks  = struct.unpack_from("<i", buf, off + 0x10)[0]
        num_chunks  = struct.unpack_from("<i", buf, off + 0x14)[0]
        if (is_heap(objects_ptr)
                and 100_000 <= max_elem <= 20_000_000
                and 1_000   <= num_elem <= max_elem
                and 64 <= max_chunks <= 4096
                and 1  <= num_chunks <= max_chunks):
            return (objects_ptr, max_elem, num_elem, max_chunks, num_chunks, 'A')

    # Layout B
    if off + 0x20 <= len(buf):
        objects_ptr = struct.unpack_from("<Q", buf, off)[0]
        prealloc    = struct.unpack_from("<Q", buf, off + 0x08)[0]
        max_elem    = struct.unpack_from("<i", buf, off + 0x10)[0]
        num_elem    = struct.unpack_from("<i", buf, off + 0x14)[0]
        max_chunks  = struct.unpack_from("<i", buf, off + 0x18)[0]
        num_chunks  = struct.unpack_from("<i", buf, off + 0x1C)[0]
        if (is_heap(objects_ptr)
                and (prealloc == 0 or is_heap(prealloc))
                and 100_000 <= max_elem <= 20_000_000
                and 1_000   <= num_elem <= max_elem
                and 64 <= max_chunks <= 4096
                and 1  <= num_chunks <= max_chunks):
            return (objects_ptr, max_elem, num_elem, max_chunks, num_chunks, 'B')

    return None


def _validate_live(cr3, base, mod_size, objects_ptr, num_chunks):
    """
    Live validation: dereference chunk[0] → item[0].Object → vtable in module.
    """
    chunk0 = ru64(cr3, objects_ptr)
    if not is_heap(chunk0): return False
    first_obj = ru64(cr3, chunk0)
    if not is_heap(first_obj): return False
    vt = ru64(cr3, first_obj)
    return vt is not None and base <= vt < base + mod_size


def find_gobjects(cr3, base, mod_size, sections):
    # Only scan writable data sections
    targets = [s for s in sections
               if any(k in s[0].lower() for k in ('data',)) or s[0] in ('DATA',)]
    if not targets:
        targets = [s for s in sections if s[0] not in ('.text', '.rdata', '.rsrc')]

    print(f"[*] Scanning {len(targets)} section(s) for FChunkedFixedUObjectArray…")
    print(f"    Sections: {[s[0] for s in targets]}")

    CHUNK = 0x10000   # 64 KB read chunks
    PREFIX_OFFSETS = [0x00, 0x10, 0x18, 0x20]  # how far into FUObjectArray is ObjObjects

    for sect_name, sect_va, sect_vsz in targets:
        print(f"\n  [{sect_name}]  {hex(sect_va)}  size={hex(sect_vsz)}", flush=True)
        pos = 0
        while pos < sect_vsz:
            n   = min(CHUNK, sect_vsz - pos)
            buf = vm_mem.read_virt(cr3, sect_va + pos, n)
            if buf is None: pos += n; continue

            for bi in range(0, len(buf) - 0x18, 8):
                result = _check_buf(buf, bi)
                if result is None: continue

                objects_ptr, max_elem, num_elem, max_chunks, num_chunks, layout = result
                # Live validation (rare — only for buffer matches)
                if not _validate_live(cr3, base, mod_size, objects_ptr, num_chunks):
                    continue

                candidate_va   = sect_va + pos + bi
                off_from_base  = candidate_va - base
                print(f"\n  [FOUND] FChunkedFixedUObjectArray (layout {layout}) @ {hex(candidate_va)}")
                print(f"          module offset : +{hex(off_from_base)}")
                print(f"          Objects       : {hex(objects_ptr)}")
                print(f"          MaxElements   : {max_elem}")
                print(f"          NumElements   : {num_elem}")
                print(f"          MaxChunks     : {max_chunks}  NumChunks: {num_chunks}")

                # Report where FUObjectArray base likely is
                pfx = 0x10
                arr_base = candidate_va - pfx
                print(f"          FUObjectArray base (prefix={hex(pfx)}): {hex(arr_base)}  +{hex(arr_base - base)}")

                return candidate_va, objects_ptr, max_elem, num_elem, max_chunks, num_chunks

            pos += n
            if (pos // CHUNK) % 16 == 0:
                pct = 100 * pos // sect_vsz
                print(f"    … {pos // 0x100000} MB / {sect_vsz // 0x100000} MB  ({pct}%)",
                      end='\r', flush=True)

    print("\n  [-] Not found.")
    return None


def dump_c1_raw(cr3, base):
    gw = ru64(cr3, base + GWORLD_C1_OFF)
    if not is_heap(gw): print("[-] C1 GWorld invalid"); return
    pl = ru64(cr3, gw + PL_OFF_C1)
    if not is_heap(pl): print("[-] C1 PL invalid"); return
    r = vm_mem.read_virt(cr3, pl + ACTORS_OFF_C1, 16)
    if r is None: print("[-] C1 TArray unreadable"); return

    dp  = struct.unpack_from("<Q", r, 0)[0]
    cnt = struct.unpack_from("<i", r, 8)[0]
    print(f"  GWorld={hex(gw)}  PL={hex(pl)}")
    print(f"  Actors TArray @ PL+{hex(ACTORS_OFF_C1)}: Count={cnt}  Data={hex(dp)}")

    if not is_heap(dp) or cnt <= 0 or cnt > 200000:
        print("  [!] Invalid — skipping raw dump"); return

    data = vm_mem.read_virt(cr3, dp, min(cnt, 32) * 8)
    if data is None: print("  [!] Cannot read actor array"); return

    print(f"\n  {'idx':>4}  {'raw value':>20}  interpretation")
    print(f"  {'─'*55}")
    for i in range(min(32, cnt)):
        val = struct.unpack_from("<Q", data, i * 8)[0]
        lo  = val & 0xFFFFFFFF
        hi  = (val >> 32) & 0xFFFFFFFF
        if val == 0:
            note = "NULL"
        elif is_heap(val):
            vt = ru64(cr3, val)
            note = f"HEAP PTR  vtbl={hex(vt) if vt else '?'}"
        elif hi == 0:
            note = f"u32 = {lo}"
        elif val < 0x100000:
            note = f"small = {val}"
        else:
            note = f"lo={hex(lo)} hi={hex(hi)}"
        print(f"  {i:4d}  {hex(val):>20}  {note}")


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
    print(f"[+] CR3={hex(cr3)}  base={hex(base)}\n")

    sections = pe_sections(cr3, base)
    print("[*] PE sections:")
    for name, va, vsz in sections:
        print(f"    {name:<14} {hex(va)}  size={hex(vsz)}")
    print()

    print("=" * 65)
    print("  PART 1: Find GObjects")
    print("=" * 65)
    result = find_gobjects(cr3, base, size, sections)

    print()
    print("=" * 65)
    print("  PART 2: Raw dump — C1 actor array (Count=120)")
    print("=" * 65)
    dump_c1_raw(cr3, base)

    print("\n[done]")


if __name__ == "__main__":
    main()
