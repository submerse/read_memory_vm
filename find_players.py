#!/usr/bin/env python3
"""
find_players.py — two approaches to find actual game actors with real positions:

1. C1 GWorld (offset 0x16b978e8) has PL+0xf0 with Count=120 actors —
   scan those for objects with |x|>1000 AND |y|>1000 (real map positions).

2. Scan .data for FUObjectArray (GObjects) via structure signature:
       [+0x10] = heap ptr (Objects chunk array)
       [+0x18] = MaxElements (large int, 100K–10M)
       [+0x1C] = NumElements (smaller int, <= MaxElements)
       [+0x20] = MaxChunks (64–1024)
       [+0x24] = NumChunks (<= MaxChunks)
   Then iterate every FUObjectItem → check for objects with real positions.
"""

import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules

MODULE_NAME = 'FortniteClient-Win64'

# Both GWorld candidates:
GWORLD_CANDIDATES = [
    (0x16c79c18, 0x190, 0xc8,  "C5 (6 actors confirmed)"),
    (0x16b978e8, 0x198, 0xf0,  "C1 (Count=120)"),
    (0x16aa2320, 0x148, 0x98,  "C2 (Count=37)"),
]

COORD_MIN, COORD_MAX = -600_000.0, 600_000.0
# Strict filter: require non-trivial x AND y (not just z)
POS_MIN_XY = 200.0   # |x| and |y| must exceed this to qualify as "real" actor position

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

def is_real_position(fx, fy, fz):
    """Position with non-trivial x AND y — actual game actor, not framework."""
    return (COORD_MIN < fx < COORD_MAX and COORD_MIN < fy < COORD_MAX
            and -2000 < fz < 60000
            and abs(fx) > POS_MIN_XY and abs(fy) > POS_MIN_XY)

ACTOR_COMP_OFFSETS = list(range(0x100, 0x400, 8))   # includes 0x258 (confirmed)
COMP_TRANS_OFFSETS = list(range(0x100, 0x200, 4))   # includes 0x118 (confirmed)

def read_position_strict(cr3, actor_va, base, mod_size):
    """Scan actor for a position where BOTH x and y are non-trivial."""
    for rc_off in ACTOR_COMP_OFFSETS:
        rc = ru64(cr3, actor_va + rc_off)
        if not has_vtable(cr3, rc, base, mod_size): continue
        for loc_off in COMP_TRANS_OFFSETS:
            raw = vm_mem.read_virt(cr3, rc + loc_off, 12)
            if raw is None: continue
            try:
                fx, fy, fz = struct.unpack_from("<3f", raw)
            except Exception:
                continue
            if is_real_position(fx, fy, fz):
                return (rc_off, loc_off, fx, fy, fz)
    return None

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


# ─── Part 1: check all GWorld candidates ─────────────────────────────────────

def check_candidate(cr3, base, size, off, pl_off, actors_off, label):
    gw = ru64(cr3, base + off)
    if not is_heap(gw):
        print(f"  [-] {label}: GWorld invalid"); return

    pl = ru64(cr3, gw + pl_off)
    if not is_heap(pl):
        print(f"  [-] {label}: PL invalid at UWorld+{hex(pl_off)}"); return

    r = vm_mem.read_virt(cr3, pl + actors_off, 16)
    if r is None:
        print(f"  [-] {label}: Actors TArray unreadable"); return

    dp  = struct.unpack_from("<Q", r, 0)[0]
    cnt = struct.unpack_from("<i", r, 8)[0]
    mx  = struct.unpack_from("<i", r, 12)[0]

    if not is_heap(dp) or cnt <= 0 or cnt > 200000 or mx < cnt:
        print(f"  [-] {label}: TArray invalid (dp={hex(dp) if dp else 0} cnt={cnt} mx={mx})"); return

    print(f"\n  [+] {label}")
    print(f"      GWorld={hex(gw)}  PL={hex(pl)}")
    print(f"      Actors TArray: Count={cnt}  Max={mx}  Data={hex(dp)}")

    # Debug: show first 8 raw element values
    print(f"      First 8 raw elements:")
    for dbg in range(min(8, cnt)):
        av_dbg = ru64(cr3, dp + dbg * 8)
        vt_dbg = None
        if av_dbg and is_heap(av_dbg):
            vt_dbg = ru64(cr3, av_dbg)
        heap_tag = "heap" if av_dbg and is_heap(av_dbg) else "non-heap"
        vt_tag = f"vtbl={hex(vt_dbg)}" if vt_dbg else "no-vtbl"
        print(f"        [{dbg}] {hex(av_dbg) if av_dbg else '0x0'}  ({heap_tag}, {vt_tag})")

    real_pos = 0
    zero_pos = 0
    bad = 0

    for i in range(min(200, cnt)):
        av = ru64(cr3, dp + i * 8)
        if not is_heap(av): bad += 1; continue
        vt = ru64(cr3, av)
        if vt is None or not (base <= vt < base + size): bad += 1; continue

        pos = read_position_strict(cr3, av, base, size)
        if pos:
            rc_off, loc_off, fx, fy, fz = pos
            real_pos += 1
            print(f"    actor[{i:4d}] {hex(av)}  vtbl={hex(vt-base)}  "
                  f"sub@+{hex(rc_off)}+{hex(loc_off)}: ({fx:.1f},{fy:.1f},{fz:.1f})")
        else:
            zero_pos += 1

    print(f"      → {real_pos} with real (x≠0,y≠0) positions, "
          f"{zero_pos} near-origin, {bad} bad (first 200)")


# ─── Part 2: find GObjects by scanning .data ─────────────────────────────────

GOBJECTS_CHUNK_SIZE = 65536 // 0x18   # 3640 items per chunk
GOBJECTS_ITEM_SIZE  = 0x18            # sizeof(FUObjectItem)

def try_gobjects_at(cr3, va, label):
    """
    Try to interpret a .data location as GUObjectArray (FUObjectArray).

    FChunkedFixedUObjectArray layout (at GUObjectArray+0x10):
      +0x00 (va+0x10): FUObjectItem** Objects        — heap ptr to chunk-pointer array
      +0x08 (va+0x18): FUObjectItem*  PreAllocated   — heap ptr or null (SKIP)
      +0x10 (va+0x20): int32 MaxElements             — typically 4194304 (0x400000)
      +0x14 (va+0x24): int32 NumElements             — runtime count (50k–2M)
      +0x18 (va+0x28): int32 MaxChunks               — typically 256 (0x100)
      +0x1c (va+0x2c): int32 NumChunks               — runtime count (1–MaxChunks)
    """
    r = vm_mem.read_virt(cr3, va + 0x10, 0x20)
    if r is None: return None

    objects_ptr = struct.unpack_from("<Q", r, 0x00)[0]   # va+0x10
    # r[0x08..0x0f] = PreAllocatedObjects — skip
    max_elem    = struct.unpack_from("<i", r, 0x10)[0]   # va+0x20
    num_elem    = struct.unpack_from("<i", r, 0x14)[0]   # va+0x24
    max_chunks  = struct.unpack_from("<i", r, 0x18)[0]   # va+0x28
    num_chunks  = struct.unpack_from("<i", r, 0x1c)[0]   # va+0x2c

    if not is_heap(objects_ptr): return None
    if not (50_000 <= max_elem <= 50_000_000): return None
    if not (1_000 <= num_elem <= max_elem): return None
    if not (32 <= max_chunks <= 8192): return None
    if not (1 <= num_chunks <= max_chunks): return None

    # Dereference chunk[0] → must be a heap array
    chunk0 = ru64(cr3, objects_ptr)
    if not is_heap(chunk0): return None

    # First item in chunk0 should be a non-null pointer
    first_obj = ru64(cr3, chunk0)
    if not first_obj or not is_heap(first_obj): return None

    return (objects_ptr, max_elem, num_elem, max_chunks, num_chunks)


def scan_gobjects(cr3, base, size, sections):
    """Scan .data section for FUObjectArray."""
    data_sects = [s for s in sections if s[0] in ('.data', 'DATA', '.bss')]
    if not data_sects:
        data_sects = [s for s in sections if 'data' in s[0].lower()]
    if not data_sects:
        print("  [!] No .data section found in PE sections")
        return None

    for sect_name, sect_va, sect_vsz in data_sects:
        print(f"  [*] Scanning '{sect_name}' ({hex(sect_va)}, size={hex(sect_vsz)})…")
        chunk_size = 0x10000
        pos = 0
        while pos < sect_vsz:
            n    = min(chunk_size, sect_vsz - pos)
            data = vm_mem.read_virt(cr3, sect_va + pos, n)
            if data is None:
                pos += n; continue
            for i in range(0, len(data) - 0x30, 8):
                candidate_va = sect_va + pos + i
                result = try_gobjects_at(cr3, candidate_va, hex(candidate_va))
                if result is not None:
                    objects_ptr, max_elem, num_elem, max_chunks, num_chunks = result
                    print(f"\n  [+] GObjects candidate at {hex(candidate_va)}")
                    print(f"      module offset: +{hex(candidate_va - base)}")
                    print(f"      Objects={hex(objects_ptr)}  "
                          f"MaxElem={max_elem}  NumElem={num_elem}  "
                          f"Chunks={num_chunks}/{max_chunks}")
                    return candidate_va, objects_ptr, num_elem, num_chunks
            pos += n

    print("  [-] GObjects not found in .data")
    return None


def iterate_gobjects(cr3, base, mod_size, objects_ptr, num_elem, num_chunks):
    """
    Iterate FUObjectArray looking for actors with real game positions.
    objects_ptr → FUObjectItem*[num_chunks]
    Each chunk → FUObjectItem[CHUNK_SIZE], item.Object at offset 0
    """
    print(f"\n[*] Iterating GObjects ({num_elem} objects, {num_chunks} chunks)…")
    print(f"    Looking for objects with |x|>{POS_MIN_XY} AND |y|>{POS_MIN_XY}…\n")

    found_actors = 0
    checked = 0

    for ci in range(num_chunks):
        chunk_ptr = ru64(cr3, objects_ptr + ci * 8)
        if not is_heap(chunk_ptr): continue

        # Read chunk in bulk
        chunk_data = vm_mem.read_virt(cr3, chunk_ptr, GOBJECTS_CHUNK_SIZE * GOBJECTS_ITEM_SIZE)
        if chunk_data is None: continue

        for oi in range(GOBJECTS_CHUNK_SIZE):
            item_off = oi * GOBJECTS_ITEM_SIZE
            if item_off + 8 > len(chunk_data): break
            obj_va = struct.unpack_from("<Q", chunk_data, item_off)[0]

            if not is_heap(obj_va): continue
            checked += 1

            vt = ru64(cr3, obj_va)
            if vt is None or not (base <= vt < base + mod_size): continue

            pos = read_position_strict(cr3, obj_va, base, mod_size)
            if pos:
                rc_off, loc_off, fx, fy, fz = pos
                found_actors += 1
                print(f"  obj[{ci}:{oi}] {hex(obj_va)}  vtbl=+{hex(vt-base)}  "
                      f"sub@+{hex(rc_off)}+{hex(loc_off)}: ({fx:.1f},{fy:.1f},{fz:.1f})")
                if found_actors >= 100:
                    print(f"\n  [*] Stopped at 100 actors. Checked {checked} objects.")
                    return

    print(f"\n  [*] Done. Found {found_actors} actors with real positions. "
          f"Checked {checked} live objects.")


# ─── main ────────────────────────────────────────────────────────────────────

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

    # ── Part 1: all GWorld candidates ─────────────────────────────────────────
    print("=" * 65)
    print("  PART 1: GWorld candidates — looking for actors with real positions")
    print("=" * 65)
    for off, pl_off, actors_off, label in GWORLD_CANDIDATES:
        check_candidate(cr3, base, size, off, pl_off, actors_off, label)

    # ── Part 2: find GObjects ──────────────────────────────────────────────────
    print(f"\n{'='*65}")
    print("  PART 2: Scanning .data for GObjects (FUObjectArray)")
    print(f"{'='*65}")
    sections = pe_sections(cr3, base)
    result = scan_gobjects(cr3, base, size, sections)

    if result:
        go_va, objects_ptr, num_elem, num_chunks = result
        iterate_gobjects(cr3, base, size, objects_ptr, num_elem, num_chunks)

    print("\n[done]")


if __name__ == "__main__":
    main()
