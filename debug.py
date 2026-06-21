#!/usr/bin/env python3
"""Debug script to verify reads are working correctly."""

import struct, time, sys, importlib.util
sys.path.insert(0, '/home/sub/claude/memory_reader')

# load v1.0.py (dot in filename prevents normal import)
spec = importlib.util.spec_from_file_location("v10", "/home/sub/claude/memory_reader/v1.0.py")
v10 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v10)
load_page_map = v10.load_page_map
Memory        = v10.Memory
va_to_gpa     = v10.va_to_gpa

PAGE_MAP_FILE  = "/home/sub/pid16884_pages.txt"
CLIENT_DLL     = 0x65720000

ENTITY_LIST_PTR    = 0x04E2520C
ENTITY_STRIDE      = 0x8
ENTITY_COUNT       = 64
TEAM_OFFSET        = 0xEC
HEALTH_OFFSET      = 0xF8
LOCAL_PLAYER_BASE    = 0x0523BCC4
LOCAL_PLAYER_OFFSETS = [0x8C, 0x40, 0xB8]

def main():
    print("[*] Loading page map...")
    pages = load_page_map(PAGE_MAP_FILE)

    pm = Memory(pages)
    client = CLIENT_DLL
    print(f"[*] client.dll base: 0x{client:x}")

    # 1. Check if client.dll base VA is in page map at all
    gpa = va_to_gpa(pages, client)
    print(f"\n[1] client.dll VA 0x{client:x} -> GPA: {hex(gpa) if gpa else 'NOT IN PAGE MAP (stale dump?)'}")

    # 2. Read raw bytes at client + ENTITY_LIST_PTR
    ep_va = client + ENTITY_LIST_PTR
    raw = pm.read_bytes(ep_va, 4)
    entity_list_val = pm.read_uint(ep_va)
    print(f"\n[2] ENTITY_LIST_PTR VA 0x{ep_va:x}")
    print(f"    raw bytes: {raw.hex()}")
    print(f"    as uint:   0x{entity_list_val:x} ({entity_list_val})")
    if entity_list_val == 0:
        print("    !! ZERO — either VA not in page map, or offset is wrong")

    # 3. Follow local player pointer chain
    print(f"\n[3] Local player pointer chain:")
    lp_va = client + LOCAL_PLAYER_BASE
    print(f"    client + 0x{LOCAL_PLAYER_BASE:x} = VA 0x{lp_va:x}")
    val = pm.read_uint(lp_va)
    print(f"    [0x{lp_va:x}] = 0x{val:x}")
    for i, offset in enumerate(LOCAL_PLAYER_OFFSETS):
        if val == 0:
            print(f"    !! NULL pointer at step {i}, can't follow chain")
            break
        next_va = val + offset
        next_val = pm.read_uint(next_va)
        print(f"    [0x{val:x} + 0x{offset:x}] = [0x{next_va:x}] = 0x{next_val:x}")
        val = next_val

    # 4. Read first few entity slots
    print(f"\n[4] First 5 entity slots:")
    base = client + ENTITY_LIST_PTR
    for i in range(5):
        ptr = pm.read_uint(base + i * ENTITY_STRIDE)
        if ptr:
            team   = pm.read_int(ptr + TEAM_OFFSET)
            health = pm.read_int(ptr + HEALTH_OFFSET)
            print(f"    [{i}] entity=0x{ptr:x}  team={team}  health={health}")
        else:
            print(f"    [{i}] NULL")

    # 5. Check how many page map hits we get for client.dll range
    client_end = client + 0x5509000
    hits = sum(1 for va, gpa, sz in pages if client <= va < client_end)
    print(f"\n[5] Pages in client.dll range: {hits} (total dll size ~0x5509000)")
    if hits == 0:
        print("    !! No pages mapped — page map is stale, re-dump needed")

    pm.close()

if __name__ == "__main__":
    main()
